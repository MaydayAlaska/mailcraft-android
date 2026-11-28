// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Send/Receive of an IMAP account by a host with no window (MB3.19), against a runner that asks
//! no server. Nothing here leaves this machine.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mailcraft_engine::Session;
use mailcraft_engine::sync_driver::ClientIds;
use mailcraft_model::sync::{SyncRequest, SyncResult, SyncStage, SyncStep};
use mailcraft_model::{AccountKind, Mailbox, Security, Server};

use crate::secrets::{SecretError, SecretStore, secret_key};
use crate::sync::{Adopted, Context, Left, SendReceive, Step, Taken};
use crate::{Host, Platform, init};

struct Quiet;
impl Platform for Quiet {}

#[derive(Default)]
struct Store(Mutex<HashMap<String, String>>);
impl SecretStore for Store {
    fn get(&self, key: &str) -> Option<String> {
        self.0.lock().unwrap().get(key).cloned()
    }
    fn set(&self, key: &str, secret: &str) -> Result<(), SecretError> {
        self.0.lock().unwrap().insert(key.into(), secret.into());
        Ok(())
    }
    fn delete(&self, key: &str) {
        self.0.lock().unwrap().remove(key);
    }
}

fn host() -> Host {
    init(Arc::new(Quiet)).unwrap()
}

fn session() -> (Session, u64) {
    let mut mb = Mailbox::with_local_account("Me", "me@example.org");
    let a = &mut mb.accounts[0];
    a.kind = AccountKind::Imap;
    a.incoming = Some(Server { host: "imap.example.org".into(), port: 993, security: Security::Tls });
    a.outgoing = Some(Server { host: "smtp.example.org".into(), port: 465, security: Security::Tls });
    let id = a.id;
    (Session::new(mb), id)
}

fn ctx(store: &Store) -> Context<'_> {
    Context {
        secrets: Some(store),
        remember: true,
        ids: ClientIds::default(),
        now_ms: 10_000.0,
        now_s: 1_000,
        minutes: 5.0,
        persist: None,
        unconfirmed: false,
        data_removed: false,
        job_busy: None,
    }
}

/// What the runner saw of each request: the password, and how many of a folder's newest messages
/// it was to bring.
type Seen = Arc<Mutex<Vec<(String, u32)>>>;

/// A phone's Send/Receive whose IMAP runs hand back `pieces` (the last made the last).
fn phone(seen: &Seen, pieces: Vec<SyncResult>) -> SendReceive {
    let seen = seen.clone();
    SendReceive::new().graph_only().with_imap().with_imap_runner(move |req: SyncRequest, _cancel, emit| {
        seen.lock().unwrap().push((req.password.clone(), req.max_per_folder));
        let count = pieces.len();
        for (i, piece) in pieces.iter().enumerate() {
            let mut piece = piece.clone();
            (piece.account, piece.email) = (req.account.id, req.account.email.clone());
            piece.partial = i + 1 < count;
            emit(piece);
        }
    })
}

fn signed_in() -> SyncResult {
    SyncResult { step: Some(SyncStep::new(SyncStage::Reading, "Inbox", 0, 0)), ..Default::default() }
}

/// Take in until the run is over (a few seconds at most).
fn until_over(sr: &mut SendReceive, s: &mut Session, c: &Context) -> Taken {
    for _ in 0..2_000 {
        match sr.take_result(s, c) {
            Taken::Piece | Taken::Pending => std::thread::sleep(Duration::from_millis(2)),
            other => return other,
        }
    }
    panic!("the run never ended");
}

#[test]
fn without_imap_an_imap_account_is_left_to_the_front_end() {
    let (mut s, id) = session();
    let store = Store::default();
    let c = ctx(&store);
    let mut sr = SendReceive::new().graph_only();
    assert!(!sr.eligible(&s, id));
    assert!(sr.start_round(&mut s, &c, &[id]));
    assert!(matches!(sr.what_to_run(&host(), &mut s, &c), Step::Unsupported { account, kind: AccountKind::Imap } if account == id));
}

#[test]
fn a_round_the_owner_asked_for_without_a_password_asks_for_one() {
    let (mut s, id) = session();
    let store = Store::default();
    let c = ctx(&store);
    let seen = Seen::default();
    let mut sr = phone(&seen, vec![signed_in()]);
    assert!(sr.eligible(&s, id));
    assert!(sr.start_round(&mut s, &c, &[id]));
    match sr.what_to_run(&host(), &mut s, &c) {
        Step::Password { account, address } => {
            assert_eq!(account, id);
            assert_eq!(address, "me@example.org");
        }
        other => panic!("expected a question for the password, got {other:?}"),
    }
    assert!(seen.lock().unwrap().is_empty(), "nothing went to a server");
}

#[test]
fn a_password_the_server_takes_is_kept_in_the_store_and_the_run_is_capped() {
    let (mut s, id) = session();
    let store = Store::default();
    let c = ctx(&store);
    let seen = Seen::default();
    let mut sr = phone(&seen, vec![signed_in(), SyncResult::default()]);
    sr.set_imap_cap(500);
    assert_eq!(sr.adopt_password(&s, &c, id, "hunter2"), Adopted::Kept);
    let key = secret_key("password", s.mailbox.account(id).unwrap());
    assert_eq!(store.get(&key), None, "not kept before a server has taken it");
    assert!(sr.start_round(&mut s, &c, &[id]));
    assert!(matches!(sr.what_to_run(&host(), &mut s, &c), Step::Started { account } if account == id));
    assert!(matches!(until_over(&mut sr, &mut s, &c), Taken::Done { account, ref errors } if account == id && errors.is_empty()));
    assert_eq!(*seen.lock().unwrap(), [("hunter2".to_string(), 500)]);
    assert_eq!(store.get(&key).as_deref(), Some("hunter2"));
    assert!(sr.take_written_keys().contains(&key), "the entry is reported for Remove local data");
}

#[test]
fn a_stored_password_lets_a_round_go_and_a_refused_one_is_forgotten() {
    let (mut s, id) = session();
    let store = Store::default();
    let key = secret_key("password", s.mailbox.account(id).unwrap());
    store.set(&key, "old").unwrap();
    let c = ctx(&store);
    let seen = Seen::default();
    let refused = SyncResult { sign_in_refused: true, errors: vec!["Couldn't check for new mail: sign-in failed".into()], ..Default::default() };
    let mut sr = phone(&seen, vec![refused]);
    assert!(sr.start_round(&mut s, &c, &[id]));
    assert!(matches!(sr.what_to_run(&host(), &mut s, &c), Step::Started { .. }));
    assert!(matches!(until_over(&mut sr, &mut s, &c), Taken::PasswordRefused { account, ref errors } if account == id && errors.len() == 1));
    assert_eq!(seen.lock().unwrap().first().map(|(p, _)| p.clone()).as_deref(), Some("old"));
    assert_eq!(store.get(&key), None, "a refused password is not tried again");
    assert!(sr.start_round(&mut s, &c, &[id]));
    assert!(matches!(sr.what_to_run(&host(), &mut s, &c), Step::Password { .. }), "the owner is asked again");
}

#[test]
fn a_run_whose_thread_ends_without_its_last_piece_ends_with_a_problem() {
    let (mut s, id) = session();
    let store = Store::default();
    let c = ctx(&store);
    let mut sr = SendReceive::new().graph_only().with_imap().with_imap_runner(|_req, _cancel, _emit| {});
    sr.adopt_password(&s, &c, id, "pw");
    assert!(sr.start_round(&mut s, &c, &[id]));
    assert!(matches!(sr.what_to_run(&host(), &mut s, &c), Step::Started { .. }));
    assert!(matches!(until_over(&mut sr, &mut s, &c), Taken::Done { ref errors, .. } if !errors.is_empty()));
    assert!(!sr.busy());
}

#[test]
fn nothing_is_kept_or_run_while_the_mailbox_is_held() {
    let (mut s, id) = session();
    let store = Store::default();
    let key = secret_key("password", s.mailbox.account(id).unwrap());
    store.set(&key, "pw").unwrap();
    let c = Context { unconfirmed: true, ..ctx(&store) };
    let seen = Seen::default();
    let mut sr = phone(&seen, vec![signed_in()]);
    assert_eq!(sr.adopt_password(&s, &c, id, "typed"), Adopted::Refused);
    assert!(!sr.start_round(&mut s, &c, &[id]));
    assert!(matches!(sr.what_to_run(&host(), &mut s, &c), Step::Idle));
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn a_quiet_round_without_a_password_leaves_the_account_out_without_asking() {
    let (mut s, id) = session();
    let store = Store::default();
    let c = ctx(&store);
    let seen = Seen::default();
    let mut sr = phone(&seen, vec![signed_in()]);
    s.driver.round.begin_round(&[id], true);
    assert!(matches!(sr.what_to_run(&host(), &mut s, &c), Step::LeftOut { why: Left::NoSignIn, .. }));
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn an_empty_or_overlong_password_and_an_account_not_run_here_are_refused() {
    let (s, id) = session();
    let store = Store::default();
    let c = ctx(&store);
    let mut sr = phone(&Seen::default(), Vec::new());
    assert_eq!(sr.adopt_password(&s, &c, id, ""), Adopted::Refused);
    assert_eq!(sr.adopt_password(&s, &c, id, &"x".repeat(5_000)), Adopted::Refused);
    assert_eq!(sr.adopt_password(&s, &c, id + 99, "pw"), Adopted::Refused);
}
