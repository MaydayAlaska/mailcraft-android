// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Send/Receive of an IMAP account that signs in with a password, for a host with no window
//! (MB3.19): the engine says what the run is to do (`mailcraft_engine::cmd::account::sync_request`),
//! `mailcraft-net` does it over IMAP and SMTP on a thread of the host's, and its answer is taken in
//! piece by piece (`apply_sync_parts`), as the desktop window does.
//!
//! The password is the owner's, handed in by the binding ([`SendReceive::adopt_password`]), or
//! the credential store's when the owner lets sign-ins be remembered. It is kept in memory for the
//! session, written to the store only once a server has taken it, and forgotten (here and there)
//! when a server refuses it, so that the owner is asked again. It never appears in a log line,
//! an error or `Debug` output.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};

use mailcraft_engine::Session;
use mailcraft_engine::cmd::account::{MAX_PIECES_TOGETHER, SyncTotals};
use mailcraft_model::sync::{SyncPhase, SyncRequest, SyncResult};
use mailcraft_model::{Account, AccountKind, Id};

use super::{Adopted, Context, Left, Leg, Running, SendReceive, Step, Taken};
use crate::secrets::secret_key;
use crate::{Host, Platform};

/// How an IMAP account's run is done: given the request, the flag that calls it off, and where to
/// hand each piece of the answer (the last one not `partial`).
pub type ImapRunner = Arc<dyn Fn(SyncRequest, &AtomicBool, &mut dyn FnMut(SyncResult)) + Send + Sync>;

/// Most pieces of an answer waiting between the run's thread and the host: a busy host holds the
/// run back instead of piling them up.
const PIECES_WAITING: usize = 8;

/// Most passwords held for a session, and the longest one kept: what the owner types is hostile
/// text like any other.
const MAX_PASSWORD: usize = 4096;

/// What an IMAP run hands back, and what its pieces have come to so far.
pub(super) struct ImapLeg {
    pieces: Receiver<SyncResult>,
    totals: SyncTotals,
    /// A piece said the incoming server let the run in: the password is a good one.
    signed_in: bool,
    /// A server refused the password.
    refused: bool,
}

/// Whether an account's mail is run here when IMAP is on: an IMAP account with an incoming server
/// that signs in with a password (one that signs in on a provider's page is the window's for now).
pub(super) fn runs(a: &Account) -> bool {
    a.kind == AccountKind::Imap && a.oauth.is_none() && a.incoming.is_some()
}

pub(super) fn real_runner() -> ImapRunner {
    #[cfg(not(target_arch = "wasm32"))]
    return Arc::new(|request, cancel, emit| mailcraft_net::sync_with(&request, cancel, emit));
    #[cfg(target_arch = "wasm32")]
    Arc::new(|request, _cancel, emit| {
        emit(SyncResult {
            account: request.account.id,
            email: request.account.email.clone(),
            errors: vec!["this build can't connect to mail servers".into()],
            ..Default::default()
        })
    })
}

impl SendReceive {
    /// Run IMAP accounts that sign in with a password too (the phone's), besides Microsoft ones,
    /// when [`graph_only`](Self::graph_only) is on. The desktop leaves this off: its window runs them.
    #[must_use]
    pub fn with_imap(mut self) -> Self {
        self.imap = true;
        self
    }

    /// IMAP runs done as `runner` says, which asks no server (the tests').
    #[must_use]
    pub fn with_imap_runner(mut self, runner: impl Fn(SyncRequest, &AtomicBool, &mut dyn FnMut(SyncResult)) + Send + Sync + 'static) -> Self {
        self.imap_runner = Arc::new(runner);
        self
    }

    /// Bring down at most `newest` of each folder's newest messages in an IMAP run (a phone keeps
    /// less than a computer), unless the mailbox asks for fewer; 0 leaves it to the mailbox.
    pub fn set_imap_cap(&mut self, newest: u32) {
        self.imap_cap = newest;
    }

    /// Take in the password the owner typed for `account`: kept for the session, and in the
    /// credential store once a server has taken it (when the owner lets sign-ins be remembered).
    /// Refused for an account that is gone or not run here, an empty or overlong password, and
    /// while the mailbox is unconfirmed or its data removed.
    pub fn adopt_password(&mut self, session: &Session, ctx: &Context, account: Id, password: &str) -> Adopted {
        self.follow_opening(session);
        let Some(a) = session.mailbox.account(account) else { return Adopted::Refused };
        if ctx.held() || !runs(a) || password.is_empty() || password.len() > MAX_PASSWORD {
            return Adopted::Refused;
        }
        self.passwords.insert(account, password.to_string());
        Adopted::Kept
    }

    /// Forget the password this session holds for `account` (it was removed): the credential
    /// store's entry is the caller's to remove.
    pub fn forget_password_of(&mut self, account: Id) {
        self.passwords.remove(&account);
        self.trying.remove(&account);
    }

    /// The password `account` signs in with: this session's, else the credential store's (only
    /// when the owner lets sign-ins be remembered). Nothing while the mailbox is unconfirmed or
    /// its data removed.
    pub(super) fn password_for(&self, session: &Session, ctx: &Context, account: Id) -> Option<String> {
        if ctx.held() {
            return None;
        }
        if let Some(kept) = self.passwords.get(&account).filter(|p| !p.is_empty()) {
            return Some(kept.clone());
        }
        let (store, a) = (ctx.secrets?, session.mailbox.account(account)?);
        if !ctx.remember {
            return None;
        }
        store.get(&secret_key("password", a)).filter(|p| !p.is_empty() && p.len() <= MAX_PASSWORD)
    }

    /// Forget `account`'s password, here and in the credential store: a server refused it.
    fn forget_password(&mut self, session: &Session, ctx: &Context, account: Id) {
        self.passwords.remove(&account);
        self.trying.remove(&account);
        if let (Some(store), Some(a)) = (ctx.secrets, session.mailbox.account(account)) {
            store.delete(&secret_key("password", a));
        }
    }

    /// Keep the password the run went with in the credential store, a server having taken it.
    fn keep_password(&mut self, session: &Session, ctx: &Context, account: Id) {
        let Some(password) = self.trying.remove(&account) else { return };
        // Kept for the session in any case: the owner isn't asked again for this one.
        self.passwords.insert(account, password.clone());
        let (Some(store), Some(a)) = (ctx.secrets, session.mailbox.account(account)) else { return };
        if !ctx.remember || ctx.held() {
            return;
        }
        let key = secret_key("password", a);
        if store.get(&key).as_deref() == Some(password.as_str()) {
            return;
        }
        // Every entry written must be reportable for the data-removal contract (see `remember`).
        if self.written.len() >= 1000 && !self.written.contains(&key) {
            log::warn!("couldn't keep a password in the operating system's credential store: too many entries are waiting to be reported");
            return;
        }
        if store.set(&key, &password).is_err() {
            log::warn!("couldn't keep a password in the operating system's credential store");
            store.delete(&key);
        } else if !self.written.contains(&key) {
            self.written.push(key);
        }
    }

    /// Start `account`'s IMAP run on a thread of the host's.
    pub(super) fn start_imap(&mut self, host: &Host, session: &mut Session, ctx: &Context, account: Id, quiet: bool) -> Step {
        // A message an earlier run handed over, whose answer never came back, may have gone: it
        // is held for the owner, never sent again by itself (AU3-26).
        let _ = session.send_hold_unanswered(account);
        let Some(password) = self.password_for(session, ctx, account) else {
            session.sync_progress.leave_out(account);
            let address = session.mailbox.account(account).map(|a| a.email.clone()).unwrap_or_default();
            return if quiet { Step::LeftOut { account, why: Left::NoSignIn } } else { Step::Password { account, address } };
        };
        let mut request = match mailcraft_engine::cmd::account::sync_request(session, account) {
            Ok(request) => request,
            Err(e) => {
                log::warn!("send/receive, account {account}: the mailbox couldn't make the request: {e}");
                session.sync_progress.leave_out(account);
                return Step::LeftOut { account, why: Left::Refused };
            }
        };
        // A run that only tells the server what changed here, when that is all it was started for.
        request.push_only = session.driver.round.push_only_next.remove(&account) && quiet && request.outbox.is_empty();
        if self.imap_cap > 0 && (request.max_per_folder == 0 || request.max_per_folder > self.imap_cap) {
            request.max_per_folder = self.imap_cap;
        }
        request.password.clone_from(&password);
        // What it sends is marked so, on disk, before it leaves (AU3-26).
        let going: Vec<Id> = request.outbox.iter().map(|m| m.id).collect();
        if let Some(rev) = session.send_marking(account, &going)
            && let Some(persist) = ctx.persist
            && let Err(e) = persist(session, rev)
        {
            log::warn!("send/receive: the mailbox couldn't be saved before sending; nothing is sent: {e}");
            session.sending_answered(account);
            session.sync_progress.leave_out(account);
            return Step::LeftOut { account, why: Left::NotSaved };
        }
        self.trying.insert(account, password);
        let (tx, pieces) = sync_channel(PIECES_WAITING);
        // A flag of this run's own: an earlier job that is still winding down can't call it off.
        self.cancel = Arc::new(AtomicBool::new(false));
        let cancel = self.cancel.clone();
        let runner = self.imap_runner.clone();
        session.sync_progress.phase(account, SyncPhase::Sending);
        let answer = host.run_job(
            "send-receive",
            move |_platform: &dyn Platform| {
                runner(request, &cancel, &mut |piece| {
                    // Nobody is listening any more: stop.
                    if tx.send(piece).is_err() {
                        cancel.store(true, Ordering::Relaxed);
                    }
                })
            },
            || {},
        );
        // (The pieces are the answer; the job's own says only that its thread is over.)
        drop(answer);
        self.running = Some(Running {
            account,
            quiet,
            opening: session.openings(),
            leg: Leg::Imap(ImapLeg { pieces, totals: SyncTotals::default(), signed_in: false, refused: false }),
            baseline: None,
            called_off: false,
            stopped: false,
            errors: Vec::new(),
            full: false,
        });
        Step::Started { account }
    }

    /// Take in what the IMAP run under way has brought so far, and end it with its last piece.
    pub(super) fn take_imap(&mut self, session: &mut Session, ctx: &Context) -> Taken {
        let Some(running) = self.running.as_mut() else { return Taken::Nothing };
        let (account, quiet) = (running.account, running.quiet);
        let Leg::Imap(leg) = &mut running.leg else { return Taken::Nothing };
        let mut pieces = Vec::new();
        let mut gone = false;
        while pieces.len() < MAX_PIECES_TOGETHER {
            match leg.pieces.try_recv() {
                Ok(piece) => {
                    let partial = piece.partial;
                    pieces.push(piece);
                    if !partial {
                        break;
                    }
                }
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    gone = true;
                    break;
                }
            }
        }
        if pieces.is_empty() && !gone {
            return Taken::Pending;
        }
        let last = pieces.last().is_some_and(|piece| !piece.partial);
        let downloading = pieces.iter().any(|piece| !piece.folders.is_empty());
        leg.signed_in |= pieces.iter().any(|piece| piece.step.as_ref().is_some_and(|step| step.stage.signed_in()));
        leg.refused |= pieces.iter().any(|piece| piece.sign_in_refused);
        if !pieces.is_empty() {
            match mailcraft_engine::cmd::account::apply_sync_parts(session, &mut leg.totals, pieces) {
                Ok(_) => {}
                Err(e) => {
                    leg.totals.errors.push(e.to_string());
                    session.driver.sending.doubted();
                }
            }
        }
        // Once it brings mail down, the run has told the server what there was to tell: what
        // waits beyond what waits at this moment was done here since.
        if downloading && running.baseline.is_none() {
            running.baseline = Some(mailcraft_engine::sync_driver::waiting_to_go(session, account));
        }
        if !last && !gone {
            // Something the owner did waits while a long run is still bringing mail down: the run
            // is called off, which loses nothing, and the next one tells the server first.
            if !running.called_off
                && !running.stopped
                && let Some(baseline) = running.baseline
                && session.driver.auto_sync()
                && session.driver.round.run_look_due(true, ctx.now_ms)
                && mailcraft_engine::sync_driver::waiting_to_go(session, account) > baseline
            {
                self.cancel.store(true, Ordering::Relaxed);
                running.called_off = true;
            }
            return Taken::Piece;
        }
        // The run is over: its last piece came, or its thread ended without one.
        let called_off = running.called_off;
        let Some(Running { leg: Leg::Imap(leg), .. }) = self.running.take() else { return Taken::Nothing };
        let ImapLeg { mut totals, signed_in, refused, .. } = leg;
        if !last {
            log::warn!("send/receive, account {account}: the run stopped without an answer (its thread ended early)");
            session.end_run_unfinished(account);
            totals.errors.push("Send/Receive stopped unexpectedly".into());
        }
        // What it sent is filed, and what it didn't is known not to have gone (AU3-26).
        session.send_run_answered(account);
        session.sync_progress.end(account, false);
        // Called off so that what the owner did could go out: it goes on at once, as it was.
        if called_off {
            session.driver.round.put_back(account, quiet);
        }
        let waiting = mailcraft_engine::sync_driver::waiting_to_go(session, account);
        session.driver.round.note_pushed(account, waiting, ctx.now_ms);
        if refused {
            self.forget_password(session, ctx, account);
            return Taken::PasswordRefused { account, errors: totals.errors };
        }
        if signed_in || (totals.errors.is_empty() && !totals.stopped) {
            self.keep_password(session, ctx, account);
        } else {
            self.trying.remove(&account);
        }
        Taken::Done { account, errors: totals.errors }
    }
}
