// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
//! Accounts that sign in with a password on the phone (MB3.19): IMAP for the mail, SMTP for what
//! is sent. Add Account suggests the servers from the address ([`Core::suggest_mail_settings`]),
//! the owner confirms them or types their own, and [`Core::add_mail_account`] checks that the
//! servers take the password before the account is made. A password that stops working is asked
//! for again (`Event::PasswordNeeded`) and handed in with [`Core::set_account_password`].
//!
//! Everything about the servers is decided here, in Rust: the suggestion (`account.preset`, and
//! the lookup of `mailcraft-net` that tells nobody more than the domain, only once the owner has
//! asked), the encryption (a connection is TLS or STARTTLS, never plain, but to this phone for
//! the tests), and the check. The password never crosses back to the native side, never appears
//! in an error or a log line, and is kept in the platform's credential store only once a server
//! has taken it and only when the owner lets sign-ins be remembered.

use mailcraft_model::{Account, AccountKind, Security, Server};
use serde_json::{Value, json};

use crate::queue::{Queue, Shed, Weight};
use crate::{Core, CoreError};

/// Most of each folder's newest messages an IMAP run brings down to the phone: a phone keeps less
/// than a computer, and the rest comes down when the owner looks for older mail on the desktop.
pub(crate) const IMAP_NEWEST: u32 = 2_000;

/// The longest address, user name, host name and password taken from the native side: what the
/// owner types is hostile text like anything else.
const MAX_ADDRESS: usize = 254;
const MAX_NAME: usize = 256;
const MAX_PASSWORD: usize = 4_096;

/// How a connection to a mail server is encrypted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum Encryption {
    /// TLS from the first byte (IMAP on 993, SMTP on 465).
    Tls,
    /// A plain start that the server must turn into TLS (IMAP on 143, SMTP on 587); a server that
    /// doesn't offer it is refused, never used in the clear.
    StartTls,
    /// None at all: refused for any server but this phone itself (the tests').
    None,
}

impl From<Encryption> for Security {
    fn from(e: Encryption) -> Security {
        match e {
            Encryption::Tls => Security::Tls,
            Encryption::StartTls => Security::StartTls,
            Encryption::None => Security::None,
        }
    }
}

impl From<Security> for Encryption {
    fn from(s: Security) -> Encryption {
        match s {
            Security::Tls => Encryption::Tls,
            Security::StartTls => Encryption::StartTls,
            Security::None => Encryption::None,
        }
    }
}

/// One mail server: its host name, its port (0: the usual one for its encryption) and how the
/// connection is encrypted.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MailServer {
    pub host: String,
    pub port: u16,
    pub encryption: Encryption,
}

/// The servers an address usually takes, for Add Account to show and the owner to confirm.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MailSettings {
    /// The servers are a provider's this program knows (Gmail, iCloud, Fastmail…), not a guess.
    pub known: bool,
    /// The provider's name when it is known (`Gmail`); empty otherwise.
    pub service: String,
    /// The provider signs in on Microsoft's page: the app offers its Microsoft sign-in instead.
    pub microsoft: bool,
    /// The provider wants an app password (made in the account's security settings), not the
    /// everyday one: Gmail, iCloud, Yahoo and others; the app says so beside the password.
    pub app_password: bool,
    /// The user name the servers take: the address, unless the provider's records say otherwise.
    pub username: String,
    pub incoming: MailServer,
    pub outgoing: MailServer,
    /// A server that was found lies outside the address's own domain: the app names it to the
    /// owner, who says yes before the password goes there.
    pub outside: bool,
    /// Where the servers came from: `domain`, `mx`, `srv`, `autoconfig`, `ispdb` or `guess`.
    pub found_by: String,
    /// A word from the provider for the owner, in English (an app password is needed…); may be empty.
    pub note: String,
}

/// What the owner confirmed in Add Account.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Record)]
pub struct MailAccountSetup {
    pub email: String,
    /// The name others see on what is sent; may be empty.
    pub display_name: String,
    /// The user name the servers take; empty: the address.
    pub username: String,
    pub password: String,
    pub incoming: MailServer,
    /// The server mail goes out through; none: the account only receives.
    pub outgoing: Option<MailServer>,
    /// The outgoing server takes mail without a sign-in (a relay): it is never shown the password.
    pub outgoing_without_sign_in: bool,
    /// The owner said yes to sending the password to a server outside the address's domain.
    pub allow_outside: bool,
}

/// How adding an account that signs in with a password ended.
#[derive(Clone, Debug, PartialEq, Eq, uniffi::Enum)]
pub enum MailAccountOutcome {
    /// The servers took the password and the account is in the mailbox: start its first
    /// Send/Receive as for a Microsoft account.
    Added { account: u64, email: String },
    /// A server refused the user name or password. Nothing was kept.
    PasswordRefused { reason: String },
    /// A server couldn't be reached (no network, a wrong name or port). Nothing was kept.
    Unreachable { reason: String },
    /// A server outside the address's domain would be sent the password: the owner is asked first,
    /// and the app calls again with `allow_outside`. Nothing was sent.
    OutsideDomain { hosts: Vec<String> },
    /// Anything else (the encryption, a certificate, what the servers said); `reason` is in the
    /// interface language. Nothing was kept.
    Failed { reason: String },
}

/// What the check of the servers came to, from its own thread.
enum Checked {
    Ok,
    Refused(String),
    Unreachable(String),
    Other(String),
}

impl Shed for Checked {
    fn weight(&self) -> Weight {
        Weight::Actionable
    }
}

/// What the lookup of a domain's servers came to, from its own thread.
struct Looked(Option<Value>);

impl Shed for Looked {
    fn weight(&self) -> Weight {
        Weight::Actionable
    }
}

/// `text` without control characters, its ends trimmed, at most `most` characters long.
fn clean(text: &str, most: usize) -> String {
    text.trim().chars().filter(|c| !c.is_control()).take(most).collect()
}

/// The domain of an address, lower case, or `None` for something that isn't one.
fn domain_of(email: &str) -> Option<String> {
    let (user, domain) = email.rsplit_once('@')?;
    (!user.is_empty() && mailcraft_model::provider::is_domain(domain)).then(|| domain.to_ascii_lowercase())
}

/// A server of `account.preset`'s answer.
fn server_of(v: &Value) -> MailServer {
    let security = v.get("security").and_then(Value::as_str).and_then(Security::parse).unwrap_or(Security::Tls);
    MailServer {
        host: v.get("host").and_then(Value::as_str).map(|h| clean(h, MAX_ADDRESS)).unwrap_or_default(),
        port: v.get("port").and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).unwrap_or(0),
        encryption: security.into(),
    }
}

/// `account.preset`'s answer as Add Account shows it.
fn settings_of(v: &Value) -> MailSettings {
    let text = |key: &str| v.get(key).and_then(Value::as_str).map(|s| clean(s, MAX_NAME)).unwrap_or_default();
    let provider = text("provider");
    let outside = |key: &str| v.get(key).and_then(|s| s.get("outside")).and_then(Value::as_bool).unwrap_or(false);
    MailSettings {
        known: v.get("known").and_then(Value::as_bool).unwrap_or(false),
        service: text("service"),
        microsoft: provider == "microsoft",
        app_password: provider == "google" || text("note") == mailcraft_model::provider::APP_PASSWORD,
        username: text("username"),
        incoming: v.get("incoming").map(server_of).unwrap_or(MailServer { host: String::new(), port: 0, encryption: Encryption::Tls }),
        outgoing: v.get("outgoing").map(server_of).unwrap_or(MailServer { host: String::new(), port: 0, encryption: Encryption::Tls }),
        outside: outside("incoming") || outside("outgoing"),
        found_by: text("via"),
        note: text("note"),
    }
}

/// What `account.preset` is told of what the lookup found for a domain.
#[cfg(not(target_arch = "wasm32"))]
fn found_params(email: &str, found: &mailcraft_model::provider::Discovered) -> Value {
    let server = |s: &mailcraft_model::provider::FoundServer| json!({"host": s.server.host, "port": s.server.port, "security": s.server.security.code(), "via": s.via.code()});
    let mut params = json!({"email": email, "mx": found.exchangers});
    if found.incoming.is_some() || found.outgoing.is_some() {
        params["found"] = json!({
            "incoming": found.incoming.as_ref().map(server),
            "outgoing": found.outgoing.as_ref().map(server),
            "username": found.username,
        });
    }
    params
}

/// A server as the mailbox keeps it, checked: a host name and an encryption a connection may have.
fn server(s: &MailServer, what: &str) -> Result<Server, String> {
    let host = clean(&s.host, MAX_ADDRESS).trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return Err(format!("the {what} server needs a host name"));
    }
    Ok(Server { host, port: s.port, security: s.encryption.into() })
}

impl Core {
    /// Run `job` on a thread of its own and wait for what it says, without holding the session.
    async fn off_thread<T: Shed + Send + 'static>(&self, name: &str, job: impl FnOnce() -> T + Send + 'static, lost: T) -> T {
        let reply = Queue::<T>::new();
        let job_reply = reply.clone();
        let spawned = std::thread::Builder::new().name(name.to_string()).spawn(move || {
            // (A panic in the job is an answer, not a wait that never ends.)
            if let Ok(answer) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job)) {
                job_reply.push(answer);
            } else {
                job_reply.close();
            }
        });
        if spawned.is_err() {
            return lost;
        }
        reply.next().await.unwrap_or(lost)
    }
}

#[uniffi::export]
impl Core {
    /// The servers `email` usually takes, for Add Account to show. From the address alone first
    /// (the providers this program knows); with `look_up`, a domain nobody here knows is asked
    /// about: its mail exchangers, its SRV records, what it publishes for mail programs and
    /// Mozilla's database, which are told the domain and nothing more. Call it with `look_up` only
    /// once the owner has asked to go on. What comes back is for the owner to confirm.
    pub async fn suggest_mail_settings(&self, email: String, look_up: bool) -> Result<MailSettings, CoreError> {
        let email = clean(&email, MAX_ADDRESS);
        let lang = self.lang();
        let Some(domain) = domain_of(&email) else {
            return Err(CoreError::BadRequest { reason: lang.t("That isn't an e-mail address.").to_string() });
        };
        let for_call = email.clone();
        let first = self.call(move |s| s.run("account.preset", &json!({"email": for_call})).map_err(CoreError::from)).await?;
        if !look_up || first.get("known").and_then(Value::as_bool) == Some(true) {
            return Ok(settings_of(&first));
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let for_job = email.clone();
            let Looked(params) = self
                .off_thread(
                    "mailcraft-discover",
                    move || {
                        Looked(match mailcraft_net::discover(&domain) {
                            Ok(found) => Some(found_params(&for_job, &found)),
                            Err(_) => None,
                        })
                    },
                    Looked(None),
                )
                .await;
            // (Nothing found, or no network: the usual names stand, for the owner to change.)
            let Some(params) = params else { return Ok(settings_of(&first)) };
            let found = self.call(move |s| s.run("account.preset", &params).map_err(CoreError::from)).await?;
            Ok(settings_of(&found))
        }
        #[cfg(target_arch = "wasm32")]
        {
            let _ = domain;
            Ok(settings_of(&first))
        }
    }

    /// Add an account that signs in with a password: the servers are checked with it first
    /// (the incoming server's sign-in, then the outgoing one's), and only when both take it is
    /// the account made, the password kept for the session (and in the credential store once the
    /// first Send/Receive signs in, when the owner lets sign-ins be remembered). A server outside
    /// the address's domain is sent nothing until the owner has said yes (`allow_outside`).
    pub async fn add_mail_account(&self, setup: MailAccountSetup) -> Result<MailAccountOutcome, CoreError> {
        let lang = self.lang();
        let email = clean(&setup.email, MAX_ADDRESS);
        let Some(domain) = domain_of(&email) else {
            return Ok(MailAccountOutcome::Failed { reason: lang.t("That isn't an e-mail address.").to_string() });
        };
        if setup.password.is_empty() || setup.password.len() > MAX_PASSWORD {
            return Ok(MailAccountOutcome::Failed { reason: lang.t("Enter the account's password.").to_string() });
        }
        let incoming = match server(&setup.incoming, "incoming") {
            Ok(s) => s,
            Err(_) => return Ok(MailAccountOutcome::Failed { reason: lang.t("The incoming server needs a host name.").to_string() }),
        };
        let outgoing = match setup.outgoing.as_ref().map(|s| server(s, "outgoing")).transpose() {
            Ok(s) => s,
            Err(_) => return Ok(MailAccountOutcome::Failed { reason: lang.t("The outgoing server needs a host name.").to_string() }),
        };
        // Encrypt or refuse: plain text only to this phone itself (the tests').
        let plain = |s: &Server| s.security == Security::None && !is_loopback(&s.host);
        if plain(&incoming) || outgoing.as_ref().is_some_and(plain) {
            return Ok(MailAccountOutcome::Failed {
                reason: lang.t("MailCraft only connects to mail servers over an encrypted connection (TLS or STARTTLS).").to_string(),
            });
        }
        let outside: Vec<String> = std::iter::once(&incoming)
            .chain(outgoing.iter().filter(|_| !setup.outgoing_without_sign_in))
            .filter(|s| !is_loopback(&s.host) && !mailcraft_model::is_within(&s.host, &domain))
            .map(|s| s.host.clone())
            .collect();
        if !outside.is_empty() && !setup.allow_outside {
            return Ok(MailAccountOutcome::OutsideDomain { hosts: outside });
        }
        let display_name = clean(&setup.display_name, MAX_NAME);
        let username = clean(&setup.username, MAX_ADDRESS);
        let account = Account {
            name: email.clone(),
            email: email.clone(),
            display_name: display_name.clone(),
            kind: AccountKind::Imap,
            incoming: Some(incoming.clone()),
            outgoing: outgoing.clone(),
            username: username.clone(),
            outgoing_without_sign_in: setup.outgoing_without_sign_in && outgoing.is_some(),
            ..Default::default()
        };
        let password = setup.password.clone();
        let checked = self
            .off_thread(
                "mailcraft-check-account",
                move || check(&account, &password, lang),
                Checked::Other(lang.t("The check stopped unexpectedly.").to_string()),
            )
            .await;
        match checked {
            Checked::Ok => {}
            Checked::Refused(reason) => return Ok(MailAccountOutcome::PasswordRefused { reason }),
            Checked::Unreachable(reason) => return Ok(MailAccountOutcome::Unreachable { reason }),
            Checked::Other(reason) => return Ok(MailAccountOutcome::Failed { reason }),
        }
        let server_json = |s: &Server| json!({"host": s.host, "port": s.port, "security": s.security.code()});
        let params = json!({
            "email": email, "name": email, "displayName": display_name, "username": username, "kind": "imap", "auth": "password",
            "incoming": server_json(&incoming), "outgoing": outgoing.as_ref().map(server_json),
            "outgoingWithoutSignIn": setup.outgoing_without_sign_in && outgoing.is_some(),
        });
        let (sync, password, for_call) = (self.sync.clone(), setup.password, email.clone());
        // One job on the session's thread: the account is made and Send/Receive has its password,
        // or neither. (The same address with the same servers is the account the owner has: it
        // takes the new password.)
        let added = self
            .call(move |s| {
                let known = s.mailbox.accounts.iter().find(|a| {
                    a.kind == AccountKind::Imap && a.email.trim().eq_ignore_ascii_case(&for_call) && a.incoming.as_ref() == Some(&incoming)
                });
                let (account, made) = match known.map(|a| a.id) {
                    Some(id) => (id, false),
                    None => {
                        let made = s.run("account.add", &params).map_err(CoreError::from)?;
                        (made.get("id").and_then(Value::as_u64).ok_or(CoreError::Internal)?, true)
                    }
                };
                if !sync.adopt_password(s, account, &password) {
                    if made && s.run("account.remove", &json!({"id": account})).is_err() {
                        log::warn!("accounts: an account added for a refused password couldn't be removed again");
                    }
                    return Err(CoreError::Failed { reason: "the password could not be kept".to_string() });
                }
                Ok(account)
            })
            .await;
        match added {
            Ok(account) => Ok(MailAccountOutcome::Added { account, email }),
            Err(CoreError::Cancelled) => Err(CoreError::Cancelled),
            Err(CoreError::Failed { reason } | CoreError::BadRequest { reason }) => Ok(MailAccountOutcome::Failed { reason }),
            Err(_) => Ok(MailAccountOutcome::Failed { reason: lang.t("The account could not be added.").to_string() }),
        }
    }

    /// Hand in the password the owner typed for `account` (one that signs in with a password,
    /// whose server refused the one it had, or that has none yet): kept for the session, and in
    /// the credential store once a server takes it. Run `sync_now` after it. False when it is
    /// refused (an empty password, an account that is gone or that doesn't sign in this way).
    pub async fn set_account_password(&self, account: u64, password: String) -> Result<bool, CoreError> {
        if password.is_empty() || password.len() > MAX_PASSWORD {
            return Ok(false);
        }
        let sync = self.sync.clone();
        self.call(move |s| Ok(sync.adopt_password(s, account, &password))).await
    }
}

/// Whether `host` is this phone itself: `localhost` or a loopback address.
fn is_loopback(host: &str) -> bool {
    host.trim_end_matches('.').eq_ignore_ascii_case("localhost") || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Whether the account's servers take the password, said in `lang`.
#[cfg(not(target_arch = "wasm32"))]
fn check(account: &Account, password: &str, lang: mailcraft_i18n::Lang) -> Checked {
    match mailcraft_net::test_account(account, password) {
        Ok(()) => Checked::Ok,
        Err(e) => {
            let reason = e.said().in_lang(lang);
            if e.is_refused_sign_in() {
                Checked::Refused(reason)
            } else if e.is_unreachable() {
                Checked::Unreachable(reason)
            } else {
                Checked::Other(reason)
            }
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn check(_account: &Account, _password: &str, lang: mailcraft_i18n::Lang) -> Checked {
    Checked::Other(lang.t("This build can't connect to mail servers.").to_string())
}
