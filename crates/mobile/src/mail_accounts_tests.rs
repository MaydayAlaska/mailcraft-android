// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Accounts that sign in with a password on the phone (MB3.19), through a fake `Platform` and an
//! IMAP server on this machine that knows one invented user. Nothing leaves it.

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;

use mailcraft_engine::Session;
use mailcraft_model::{AccountKind, Mailbox};

use crate::fake_tests::{FakePlatform, block_on, now};
use crate::{Core, CoreError, Encryption, MailAccountOutcome, MailAccountSetup, MailServer};

const ADA: &str = "ada@lumen.example";
const PASSWORD: &str = "correct horse";

/// An IMAP server on this machine, in the clear (only loopback may be), that lets `ada` in with
/// [`PASSWORD`] and nobody else. Gives its port.
fn imap_server() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut out = stream.try_clone().unwrap();
                let mut lines = BufReader::new(stream);
                let _ = out.write_all(b"* OK fake IMAP ready\r\n");
                let mut line = String::new();
                while lines.read_line(&mut line).unwrap_or(0) > 0 {
                    let words: Vec<&str> = line.split_whitespace().collect();
                    let (tag, command) = (words.first().copied().unwrap_or("*"), words.get(1).map(|c| c.to_ascii_uppercase()).unwrap_or_default());
                    let reply = match command.as_str() {
                        "CAPABILITY" => format!("* CAPABILITY IMAP4rev1\r\n{tag} OK done\r\n"),
                        "LOGIN" => {
                            let user = words.get(2).map(|w| w.trim_matches('"')).unwrap_or_default();
                            let given = line.split_once(' ').and_then(|(_, rest)| rest.split_once(' ')).map(|(_, rest)| rest).unwrap_or_default();
                            if user == ADA && given.contains(&format!("\"{PASSWORD}\"")) {
                                format!("{tag} OK signed in\r\n")
                            } else {
                                format!("{tag} NO [AUTHENTICATIONFAILED] wrong user name or password\r\n")
                            }
                        }
                        "LOGOUT" => format!("* BYE see you\r\n{tag} OK done\r\n"),
                        _ => format!("{tag} BAD not here\r\n"),
                    };
                    if out.write_all(reply.as_bytes()).is_err() || command == "LOGOUT" {
                        break;
                    }
                    line.clear();
                }
            });
        }
    });
    port
}

fn empty_core() -> (Arc<Core>, Arc<FakePlatform>) {
    let platform = FakePlatform::new();
    let core = Core::start(platform.clone(), || Session::at(Mailbox::default(), now(), 0)).unwrap();
    (core, platform)
}

fn setup(port: u16, password: &str) -> MailAccountSetup {
    MailAccountSetup {
        email: ADA.into(),
        display_name: "Ada Lumen".into(),
        username: String::new(),
        password: password.into(),
        incoming: MailServer { host: "127.0.0.1".into(), port, encryption: Encryption::None },
        outgoing: None,
        outgoing_without_sign_in: false,
        allow_outside: false,
    }
}

fn imap_accounts(core: &Core) -> Vec<(u64, String)> {
    block_on(
        core.call(|s| Ok(s.mailbox.accounts.iter().filter(|a| a.kind == AccountKind::Imap).map(|a| (a.id, a.email.clone())).collect::<Vec<_>>())),
    )
    .unwrap()
}

#[test]
fn a_known_provider_is_suggested_from_the_address_alone() {
    let (core, _) = empty_core();
    let gmail = block_on(core.suggest_mail_settings("someone@gmail.com".into(), false)).unwrap();
    assert!(gmail.known && gmail.app_password && !gmail.microsoft);
    assert_eq!((gmail.incoming.host.as_str(), gmail.incoming.port, gmail.incoming.encryption), ("imap.gmail.com", 993, Encryption::Tls));
    let outlook = block_on(core.suggest_mail_settings("someone@outlook.com".into(), false)).unwrap();
    assert!(outlook.microsoft, "Outlook.com signs in on Microsoft's page");
    // Nobody here knows the domain, and nothing is looked up: the usual names, a guess.
    let guess = block_on(core.suggest_mail_settings(ADA.into(), false)).unwrap();
    assert!(!guess.known);
    assert_eq!(guess.found_by, "guess");
    assert_eq!(guess.incoming.host, "imap.lumen.example");
}

#[test]
fn something_that_isnt_an_address_is_refused() {
    let (core, _) = empty_core();
    assert!(matches!(block_on(core.suggest_mail_settings("not an address".into(), false)), Err(CoreError::BadRequest { .. })));
    let mut bad = setup(1, PASSWORD);
    bad.email = "nobody".into();
    assert!(matches!(block_on(core.add_mail_account(bad)), Ok(MailAccountOutcome::Failed { .. })));
}

#[test]
fn a_server_in_the_clear_is_refused_before_anything_is_sent() {
    let (core, _) = empty_core();
    let mut plain = setup(143, PASSWORD);
    plain.incoming.host = "imap.lumen.example".into();
    assert!(matches!(block_on(core.add_mail_account(plain)), Ok(MailAccountOutcome::Failed { .. })));
    assert!(imap_accounts(&core).is_empty());
}

#[test]
fn a_server_outside_the_domain_is_named_before_the_password_goes_there() {
    let (core, _) = empty_core();
    let mut away = setup(993, PASSWORD);
    away.incoming = MailServer { host: "mail.hosting.example".into(), port: 993, encryption: Encryption::Tls };
    match block_on(core.add_mail_account(away)).unwrap() {
        MailAccountOutcome::OutsideDomain { hosts } => assert_eq!(hosts, ["mail.hosting.example"]),
        other => panic!("expected the owner to be asked, got {other:?}"),
    }
    assert!(imap_accounts(&core).is_empty());
}

#[test]
fn a_wrong_password_adds_nothing_and_keeps_nothing() {
    let port = imap_server();
    let (core, platform) = empty_core();
    match block_on(core.add_mail_account(setup(port, "wrong horse"))).unwrap() {
        MailAccountOutcome::PasswordRefused { reason } => assert!(!reason.contains("wrong horse"), "{reason}"),
        other => panic!("expected the password to be refused, got {other:?}"),
    }
    assert!(imap_accounts(&core).is_empty());
    assert!(platform.secrets.kept.lock().unwrap().iter().all(|(_, v)| !v.contains("horse")));
}

#[test]
fn a_server_nobody_listens_on_is_unreachable() {
    let port = TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let (core, _) = empty_core();
    assert!(matches!(block_on(core.add_mail_account(setup(port, PASSWORD))).unwrap(), MailAccountOutcome::Unreachable { .. }));
    assert!(imap_accounts(&core).is_empty());
}

#[test]
fn the_right_password_adds_the_account_and_it_can_be_removed_with_its_password() {
    let port = imap_server();
    let (core, platform) = empty_core();
    let account = match block_on(core.add_mail_account(setup(port, PASSWORD))).unwrap() {
        MailAccountOutcome::Added { account, email } => {
            assert_eq!(email, ADA);
            account
        }
        other => panic!("expected the account to be added, got {other:?}"),
    };
    assert_eq!(imap_accounts(&core), [(account, ADA.to_string())]);
    // The same account again takes the new password, and makes no second account.
    assert!(
        matches!(block_on(core.add_mail_account(setup(port, PASSWORD))).unwrap(), MailAccountOutcome::Added { account: again, .. } if again == account)
    );
    assert_eq!(imap_accounts(&core).len(), 1);
    assert!(block_on(core.set_account_password(account, "another".into())).unwrap());
    assert!(!block_on(core.set_account_password(account, String::new())).unwrap());
    assert!(!block_on(core.set_account_password(account + 999, "x".into())).unwrap());
    // What the store keeps of it goes with the account.
    let key = block_on(core.call(move |s| Ok(mailcraft_host::secrets::secret_key("password", s.mailbox.account(account).unwrap())))).unwrap();
    platform.secrets.kept.lock().unwrap().push((key.clone(), "kept".into()));
    block_on(core.remove_account(account)).unwrap();
    assert!(imap_accounts(&core).is_empty());
    assert!(platform.secrets.kept.lock().unwrap().iter().all(|(k, _)| *k != key));
}
