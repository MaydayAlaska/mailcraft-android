// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
@file:Suppress("MaxLineLength")

package work.mailcraft.android

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import uniffi.mailcraft_mobile.Core
import uniffi.mailcraft_mobile.CoreException
import uniffi.mailcraft_mobile.Encryption
import uniffi.mailcraft_mobile.MailAccountOutcome
import uniffi.mailcraft_mobile.MailAccountSetup
import uniffi.mailcraft_mobile.MailServer
import uniffi.mailcraft_mobile.MailSettings

/** How a connection to a mail server is encrypted, as the form offers it: never in the clear. */
internal enum class ServerSecurity {
    Tls,
    StartTls,
    ;

    fun label(texts: Texts): String = when (this) {
        Tls -> texts.t("SSL/TLS")
        StartTls -> texts.t("STARTTLS")
    }

    fun toCore(): Encryption = when (this) {
        Tls -> Encryption.TLS
        StartTls -> Encryption.START_TLS
    }

    companion object {
        /** The core's word, as the form shows it ("none" is not offered: the core refuses it). */
        fun of(encryption: Encryption): ServerSecurity = if (encryption == Encryption.START_TLS) StartTls else Tls
    }
}

/** Which part of the form is on screen: the address and password, or the servers. */
internal enum class MailStage {
    Address,
    Servers,
}

/** What the owner typed in Add Account for an account that signs in with a password (IMAP, SMTP). */
internal data class MailForm(
    val email: String = "",
    val name: String = "",
    val password: String = "",
    val stage: MailStage = MailStage.Address,
    val username: String = "",
    val inHost: String = "",
    val inPort: String = "993",
    val inSecurity: ServerSecurity = ServerSecurity.Tls,
    val outHost: String = "",
    val outPort: String = "465",
    val outSecurity: ServerSecurity = ServerSecurity.Tls,
    /** The outgoing server takes mail without a sign-in: it is never shown the password. */
    val outNoSignIn: Boolean = false,
    /** The provider, when the servers are its own (`Gmail`). */
    val service: String = "",
    /** The provider wants an app password, not the everyday one. */
    val appPassword: Boolean = false,
    /** The servers are being looked up or checked. */
    val busy: Boolean = false,
    /** Why the last try ended, in the owner's language. */
    val notice: String? = null,
    /** Servers outside the address's domain the owner is asked about before the password goes there. */
    val outside: List<String> = emptyList(),
) {
    /** The form as the core takes it. */
    fun toCore(allowOutside: Boolean): MailAccountSetup = MailAccountSetup(
        email = email.trim(),
        displayName = name.trim(),
        username = username.trim(),
        password = password,
        incoming = MailServer(inHost.trim(), portOf(inPort), inSecurity.toCore()),
        outgoing = outHost.trim().takeIf { it.isNotEmpty() }?.let { MailServer(it, portOf(outPort), outSecurity.toCore()) },
        outgoingWithoutSignIn = outNoSignIn,
        allowOutside = allowOutside,
    )

    /** The core's suggestion put in the form; what the owner typed of the address and password stays. */
    fun with(found: MailSuggestion): MailForm = copy(
        username = found.username,
        inHost = found.incoming.host,
        inPort = found.incoming.port.toString(),
        inSecurity = found.incoming.security,
        outHost = found.outgoing.host,
        outPort = found.outgoing.port.toString(),
        outSecurity = found.outgoing.security,
        service = found.service,
        appPassword = found.appPassword,
    )

    /** Enough is typed to look the servers up: an address with a domain, and a password. */
    val canGoOn: Boolean get() = email.trim().let { it.length in 3..MAX_ADDRESS && '@' in it.drop(1) } && password.isNotEmpty()

    companion object {
        const val MAX_ADDRESS = 254
        const val MAX_FIELD = 256
        const val MAX_PASSWORD = 4096

        /** A port as typed: 0 (the usual one) for anything that isn't a port. */
        fun portOf(text: String): UShort = text.trim().toIntOrNull()?.takeIf { it in 1..MAX_PORT }?.toUShort() ?: 0u

        private const val MAX_PORT = 65_535
    }
}

/** A server the core suggested. */
internal data class SuggestedServer(val host: String, val port: Int, val security: ServerSecurity)

/** The servers the core suggested for an address (the core's words, without its types). */
internal data class MailSuggestion(
    val known: Boolean,
    val service: String,
    val microsoft: Boolean,
    val appPassword: Boolean,
    val username: String,
    val incoming: SuggestedServer,
    val outgoing: SuggestedServer,
    val outside: Boolean,
    /** The servers were found (a provider's, the domain's records), not just the usual names guessed. */
    val found: Boolean,
)

/** How adding an account that signs in with a password ended. */
internal sealed interface MailAddResult {
    class Added(val account: ULong) : MailAddResult

    class PasswordRefused(val reason: String) : MailAddResult

    class Unreachable(val reason: String) : MailAddResult

    class OutsideDomain(val hosts: List<String>) : MailAddResult

    class Failed(val reason: String) : MailAddResult
}

/** What the mail account screens ask of the core: [AccountsApi]'s part for accounts that sign in with a password. */
internal interface MailAccountsApi {
    /** The servers an address usually takes; [lookUp] asks the domain's records (only once the owner went on). */
    suspend fun suggest(email: String, lookUp: Boolean): MailSuggestion? = null

    suspend fun addMail(form: MailForm, allowOutside: Boolean): MailAddResult = MailAddResult.Failed("")

    /** Hands in the password the owner typed for an account; true when it was taken. */
    suspend fun setPassword(account: ULong, password: String): Boolean = false
}

/** [MailAccountsApi] over the Rust core. The password goes to the core and nowhere else. */
internal class CoreMailAccounts(private val core: Core) : MailAccountsApi {
    override suspend fun suggest(email: String, lookUp: Boolean): MailSuggestion? =
        try {
            suggestionOf(core.suggestMailSettings(email, lookUp))
        } catch (_: CoreException) {
            null
        }

    override suspend fun addMail(form: MailForm, allowOutside: Boolean): MailAddResult =
        try {
            when (val outcome = core.addMailAccount(form.toCore(allowOutside))) {
                is MailAccountOutcome.Added -> MailAddResult.Added(outcome.account)
                is MailAccountOutcome.PasswordRefused -> MailAddResult.PasswordRefused(outcome.reason)
                is MailAccountOutcome.Unreachable -> MailAddResult.Unreachable(outcome.reason)
                is MailAccountOutcome.OutsideDomain -> MailAddResult.OutsideDomain(outcome.hosts)
                is MailAccountOutcome.Failed -> MailAddResult.Failed(outcome.reason)
            }
        } catch (_: CoreException) {
            MailAddResult.Failed("")
        }

    override suspend fun setPassword(account: ULong, password: String): Boolean =
        try {
            core.setAccountPassword(account, password)
        } catch (_: CoreException) {
            false
        }
}

private fun serverOf(s: MailServer) = SuggestedServer(s.host, s.port.toInt(), ServerSecurity.of(s.encryption))

/** The core's suggestion as the form reads it. */
internal fun suggestionOf(s: MailSettings): MailSuggestion = MailSuggestion(
    known = s.known,
    service = s.service,
    microsoft = s.microsoft,
    appPassword = s.appPassword,
    username = s.username,
    incoming = serverOf(s.incoming),
    outgoing = serverOf(s.outgoing),
    outside = s.outside,
    found = s.known || (s.foundBy.isNotEmpty() && s.foundBy != "guess"),
)

/** The password the owner is asked for, for an account whose server refused the one it had. */
internal data class PasswordAsk(val account: ULong, val email: String, val password: String = "", val busy: Boolean = false, val refused: Boolean = false)

/** What the mail account screens ask of the app. */
@Suppress("LongParameterList")
internal class MailActions(
    /** Add Account shows the form for another kind of account (IMAP). */
    val onOpen: () -> Unit = {},
    /** Back to the Microsoft form. */
    val onClose: () -> Unit = {},
    val onChange: ((MailForm) -> MailForm) -> Unit = {},
    /** The address and password are in: the servers are looked up and, when found, checked at once. */
    val onNext: () -> Unit = {},
    /** The owner sets the servers by hand. */
    val onManual: () -> Unit = {},
    val onConnect: () -> Unit = {},
    /** The owner said yes to sending the password to the servers outside the address's domain. */
    val onAllowOutside: () -> Unit = {},
    val onBack: () -> Unit = {},
    val onPassword: (String) -> Unit = {},
    val onPasswordSubmit: () -> Unit = {},
    val onPasswordDismiss: () -> Unit = {},
)

/**
 * Add Account's form for an account that signs in with a password, and the question for a password
 * a server refused. It changes [ui] (the add screen's state and [AccountsUi.password]) and asks the
 * core only through [api]. [added] is told of an account that was added (its first Send/Receive),
 * [given] of a password handed in (Send/Receive for that account), [microsoft] that the address is a
 * Microsoft one (the Microsoft form takes over, with the address).
 */
@Suppress("TooManyFunctions", "LongParameterList")
internal class MailSetupController(
    private val api: MailAccountsApi,
    private val scope: CoroutineScope,
    private val texts: Texts,
    private val ui: MutableStateFlow<AccountsUi>,
    private val added: suspend (ULong) -> Unit,
    private val given: suspend (ULong) -> Unit,
    private val accounts: () -> List<AccountItem>,
) {
    fun actions(): MailActions = MailActions(
        onOpen = ::open,
        onClose = ::close,
        onChange = ::change,
        onNext = ::next,
        onManual = ::manual,
        onConnect = { connect(allowOutside = false) },
        onAllowOutside = { connect(allowOutside = true) },
        onBack = ::back,
        onPassword = ::typedPassword,
        onPasswordSubmit = ::submitPassword,
        onPasswordDismiss = { ui.update { it.copy(password = null) } },
    )

    /** Which try owns the form: what an earlier one comes back with is never shown. */
    private var operation = 0L

    private fun form(): AddAccountState.Mail? = ui.value.add as? AddAccountState.Mail

    private fun edit(change: (MailForm) -> MailForm) = ui.update { state ->
        val add = state.add
        if (add is AddAccountState.Mail) state.copy(add = add.copy(form = change(add.form))) else state
    }

    private fun open() = ui.update { state ->
        val email = (state.add as? AddAccountState.Form)?.email.orEmpty()
        state.copy(add = AddAccountState.Mail(MailForm(email = email)))
    }

    private fun close() {
        operation++
        ui.update { state ->
            val email = (state.add as? AddAccountState.Mail)?.form?.email.orEmpty()
            state.copy(add = AddAccountState.Form(email))
        }
    }

    private fun change(change: (MailForm) -> MailForm) = edit { before ->
        if (before.busy) {
            before
        } else {
            val after = change(before)
            after.copy(
                email = after.email.take(MailForm.MAX_ADDRESS),
                name = after.name.take(MailForm.MAX_FIELD),
                password = after.password.take(MailForm.MAX_PASSWORD),
                username = after.username.take(MailForm.MAX_ADDRESS),
                inHost = after.inHost.take(MailForm.MAX_ADDRESS),
                outHost = after.outHost.take(MailForm.MAX_ADDRESS),
                inPort = after.inPort.filter { it.isDigit() }.take(PORT_DIGITS),
                outPort = after.outPort.filter { it.isDigit() }.take(PORT_DIGITS),
                // (A change to what is checked makes the last word about it stale.)
                notice = if (after == before) before.notice else null,
                outside = emptyList(),
            )
        }
    }

    private fun back() {
        operation++
        edit { it.copy(stage = MailStage.Address, busy = false, notice = null, outside = emptyList()) }
    }

    /** The address and password are in: the servers are looked up, and checked at once when they were found. */
    private fun next() {
        val form = form()?.form ?: return
        if (!form.canGoOn || form.busy) return
        val mine = ++operation
        edit { it.copy(busy = true, notice = null) }
        scope.launch {
            val found = api.suggest(form.email, lookUp = true)
            if (mine != operation) return@launch
            when {
                found == null -> edit { it.copy(busy = false, stage = MailStage.Servers, notice = texts.t("MailCraft couldn't find the servers for this address. Enter them below.")) }
                // A Microsoft address signs in on Microsoft's page: that form takes over.
                found.microsoft -> ui.update { state -> state.copy(add = AddAccountState.Form(form.email.trim(), Notice.Microsoft)) }
                found.found && !found.outside -> {
                    edit { it.with(found) }
                    attempt(mine, allowOutside = false)
                }
                else -> edit {
                    it.with(found).copy(
                        busy = false,
                        stage = MailStage.Servers,
                        notice = if (found.found) null else texts.t("These are the usual server names for your address. Check them with your provider, then connect."),
                    )
                }
            }
        }
    }

    /** The servers by hand, with the usual names filled in. */
    private fun manual() {
        val form = form()?.form ?: return
        if (form.busy) return
        val mine = ++operation
        edit { it.copy(busy = true, notice = null) }
        scope.launch {
            val found = if (form.email.contains('@')) api.suggest(form.email, lookUp = false) else null
            if (mine != operation) return@launch
            edit { current ->
                val filled = if (found != null && current.inHost.isBlank()) current.with(found) else current
                filled.copy(busy = false, stage = MailStage.Servers)
            }
        }
    }

    private fun connect(allowOutside: Boolean) {
        val form = form()?.form ?: return
        when {
            form.busy -> Unit
            !form.canGoOn -> edit { it.copy(notice = texts.t("Enter your email address and password.")) }
            form.inHost.isBlank() -> edit { it.copy(stage = MailStage.Servers, notice = texts.t("Enter the incoming (IMAP) server.")) }
            else -> attempt(++operation, allowOutside)
        }
    }

    /** Checks the servers with the password and adds the account when they take it. */
    private fun attempt(mine: Long, allowOutside: Boolean) {
        edit { it.copy(busy = true, notice = null, outside = emptyList()) }
        scope.launch {
            val form = form()?.form ?: return@launch
            val result = api.addMail(form, allowOutside)
            if (mine != operation) return@launch
            when (result) {
                is MailAddResult.Added -> {
                    ui.update { it.copy(add = AddAccountState.Done(result.account)) }
                    added(result.account)
                }
                is MailAddResult.PasswordRefused -> edit { it.copy(busy = false, notice = refusedText(texts, it.appPassword, result.reason)) }
                is MailAddResult.Unreachable -> edit {
                    it.copy(busy = false, stage = MailStage.Servers, notice = withReason(texts.t("MailCraft couldn't reach the server. Check its name and port, and that the phone is online."), result.reason))
                }
                is MailAddResult.OutsideDomain -> edit { it.copy(busy = false, stage = MailStage.Servers, outside = result.hosts.take(MAX_HOSTS)) }
                is MailAddResult.Failed -> edit {
                    it.copy(busy = false, stage = MailStage.Servers, notice = withReason(texts.t("The account couldn't be added."), result.reason))
                }
            }
        }
    }

    /** Accounts whose password was handed in and not yet taken by their server: asked again, the question says it was refused. */
    private val handedIn = HashSet<ULong>()

    /** The core says an account needs its password: the owner is asked, unless a question is already open. */
    fun passwordNeeded(account: ULong) {
        val item = accounts().firstOrNull { it.id == account } ?: return
        val refused = handedIn.remove(account)
        ui.update { state ->
            val open = state.password
            when {
                open?.account == account -> state.copy(password = open.copy(busy = false, refused = refused || open.refused))
                open != null -> state
                else -> state.copy(password = PasswordAsk(account, item.email, refused = refused))
            }
        }
    }

    /** The owner asks to type the password again (Settings › Accounts). */
    fun askPassword(account: AccountItem) = ui.update { state ->
        if (state.password != null) state else state.copy(password = PasswordAsk(account.id, account.email))
    }

    private fun typedPassword(text: String) = ui.update { state ->
        val ask = state.password ?: return@update state
        if (ask.busy) state else state.copy(password = ask.copy(password = text.take(MailForm.MAX_PASSWORD), refused = false))
    }

    private fun submitPassword() {
        val ask = ui.value.password ?: return
        if (ask.busy || ask.password.isEmpty()) return
        ui.update { it.copy(password = ask.copy(busy = true)) }
        scope.launch {
            val taken = api.setPassword(ask.account, ask.password)
            ui.update { state ->
                if (state.password?.account != ask.account) {
                    state
                } else if (taken) {
                    state.copy(password = null)
                } else {
                    state.copy(password = ask.copy(busy = false, refused = true))
                }
            }
            if (taken) {
                handedIn.add(ask.account)
                given(ask.account)
            }
        }
    }

    private companion object {
        const val PORT_DIGITS = 5
        const val MAX_HOSTS = 4
    }
}

/** What the owner is told when a server refused the password. */
internal fun refusedText(texts: Texts, appPassword: Boolean, reason: String): String {
    val head = if (appPassword) {
        texts.t("The server didn't accept the user name or password. This provider wants an app password, made in your account's security settings, not the one you use every day.")
    } else {
        texts.t("The server didn't accept the user name or password.")
    }
    return withReason(head, reason)
}

internal fun withReason(head: String, reason: String): String = head + reason.takeIf { it.isNotBlank() }?.let { "\n$it" }.orEmpty()
