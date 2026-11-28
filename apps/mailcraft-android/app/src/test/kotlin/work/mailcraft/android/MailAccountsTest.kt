// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
@file:Suppress("MaxLineLength")

package work.mailcraft.android

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

/** A [MailAccountsApi] (and the rest of [AccountsApi]) that answers as the test says; every address is invented. */
private class FakeMailApi : AccountsApi {
    var suggestion: MailSuggestion? = gmail
    var results = ArrayDeque<MailAddResult>()
    var passwordTaken = true
    val suggested = mutableListOf<Pair<String, Boolean>>()
    val tried = mutableListOf<Pair<MailForm, Boolean>>()
    val passwords = mutableListOf<Pair<ULong, String>>()

    override suspend fun suggest(email: String, lookUp: Boolean): MailSuggestion? {
        suggested.add(email to lookUp)
        return suggestion
    }

    override suspend fun addMail(form: MailForm, allowOutside: Boolean): MailAddResult {
        tried.add(form to allowOutside)
        return results.removeFirstOrNull() ?: MailAddResult.Added(9u)
    }

    override suspend fun setPassword(account: ULong, password: String): Boolean {
        passwords.add(account to password)
        return passwordTaken
    }

    override suspend fun signIn(email: String, keep: KeepChoice): SignInResult = SignInResult.Cancelled

    override suspend fun grant(account: ULong, permission: PermissionKind): GrantResult = GrantResult.Cancelled

    override suspend fun status(account: ULong, permission: PermissionKind): PermissionStatus = PermissionStatus.Unknown

    override suspend fun remove(account: ULong): Boolean = true

    override fun approvalLink(email: String): String? = null

    override fun cancel() = Unit

    companion object {
        val gmail = MailSuggestion(
            known = true,
            service = "Gmail",
            microsoft = false,
            appPassword = true,
            username = "ada@lumen.example",
            incoming = SuggestedServer("imap.lumen.example", 993, ServerSecurity.Tls),
            outgoing = SuggestedServer("smtp.lumen.example", 465, ServerSecurity.Tls),
            outside = false,
            found = true,
        )
    }
}

private val imapAda = AccountItem(9u, "Ada Lumen", "ada@lumen.example", emptyList(), AccountItem.KIND_IMAP)

private class MailRig(val api: FakeMailApi = FakeMailApi()) {
    var accounts = listOf(imapAda)
    var changes = 0
    val firstSyncs = mutableListOf<ULong>()
    val syncs = mutableListOf<ULong>()
    val controller = AccountsController(
        api = api,
        scope = CoroutineScope(Dispatchers.Unconfined),
        texts = EnglishTexts,
        accounts = { accounts },
        changed = { changes++ },
        copy = {},
        signedIn = { account, _, added -> if (added) firstSyncs.add(account) },
        passwordGiven = { syncs.add(it) },
    )
    val ui get() = controller.ui.value
    val actions = controller.actions()
    val mail = actions.mail
    val form get() = (ui.add as AddAccountState.Mail).form

    fun typed(email: String = "ada@lumen.example", password: String = "correct horse", service: AccountService = AccountService.Other) {
        actions.onService(service)
        mail.onChange { it.copy(email = email, password = password) }
    }
}

class MailAccountsTest {
    @Test
    fun addAccountOpensOnTheChoiceOfServiceAndEachChoiceHasItsForm() {
        val rig = MailRig()
        assertEquals(AddAccountState.Choose, rig.ui.add)
        rig.actions.onService(AccountService.Microsoft)
        assertEquals(AddAccountState.Form(), rig.ui.add)
        rig.actions.onChooseAgain()
        assertEquals(AddAccountState.Choose, rig.ui.add)
        rig.actions.onService(AccountService.Gmail)
        assertEquals(AccountService.Gmail, rig.form.chosen)
        assertTrue("Gmail wants an app password, said before anything is typed", rig.form.appPassword)
        rig.mail.onClose()
        assertEquals(AddAccountState.Choose, rig.ui.add)
        rig.actions.onService(AccountService.Other)
        assertFalse(rig.form.appPassword)
        assertTrue(AddAccountState.Choose.leavesOnBack)
        assertFalse(rig.ui.add.leavesOnBack)
    }

    @Test
    fun nextLooksTheServersUpAndAKnownProviderIsCheckedAtOnceAndAdded() {
        val rig = MailRig()
        rig.typed()
        assertTrue(rig.form.canGoOn)
        rig.mail.onNext()
        assertEquals(listOf("ada@lumen.example" to true), rig.api.suggested)
        val (tried, outside) = rig.api.tried.single()
        assertEquals("imap.lumen.example", tried.inHost)
        assertEquals("correct horse", tried.password)
        assertFalse(outside)
        assertEquals(AddAccountState.Done(9u), rig.ui.add)
        assertEquals(listOf(9uL), rig.firstSyncs)
        assertEquals(1, rig.changes)
    }

    @Test
    fun aGuessIsShownForTheOwnerToConfirmNotTriedByItself() {
        val api = FakeMailApi().apply { suggestion = FakeMailApi.gmail.copy(known = false, found = false, service = "") }
        val rig = MailRig(api)
        rig.typed()
        rig.mail.onNext()
        assertTrue(api.tried.isEmpty())
        assertTrue("the server settings open", rig.form.manual)
        assertEquals("imap.lumen.example", rig.form.inHost)
        assertTrue(rig.form.notice.orEmpty().contains("usual server names"))
        rig.mail.onConnect()
        assertEquals(1, api.tried.size)
    }

    @Test
    fun aMicrosoftAddressGoesBackToTheMicrosoftSignIn() {
        val api = FakeMailApi().apply { suggestion = FakeMailApi.gmail.copy(microsoft = true) }
        val rig = MailRig(api)
        rig.typed(email = "ada@outlook.example")
        rig.mail.onNext()
        assertEquals(AddAccountState.Form("ada@outlook.example", Notice.Microsoft), rig.ui.add)
        assertTrue(api.tried.isEmpty())
    }

    @Test
    fun aRefusedPasswordSaysWhatToDoAndAnAppPasswordIsNamed() {
        val api = FakeMailApi().apply { results.add(MailAddResult.PasswordRefused("sign-in failed")) }
        val rig = MailRig(api)
        rig.typed()
        rig.mail.onNext()
        val notice = rig.form.notice.orEmpty()
        assertTrue(notice, notice.contains("app password"))
        assertFalse(rig.form.busy)
        // Typing again clears it.
        rig.mail.onChange { it.copy(password = "another") }
        assertNull(rig.form.notice)
    }

    @Test
    fun serversOutsideTheDomainAreAskedAboutAndAYesTriesAgainAllowingThem() {
        val api = FakeMailApi().apply { results.add(MailAddResult.OutsideDomain(listOf("mail.hosting.example"))) }
        val rig = MailRig(api)
        rig.typed()
        rig.mail.onNext()
        assertEquals(listOf("mail.hosting.example"), rig.form.outside)
        rig.mail.onAllowOutside()
        assertEquals(listOf(false, true), api.tried.map { it.second })
        assertEquals(AddAccountState.Done(9u), rig.ui.add)
    }

    @Test
    fun theServerSettingsOpenOnThePageWithTheUsualNamesAndCloseAgain() {
        val rig = MailRig()
        rig.typed()
        rig.mail.onManual()
        assertEquals(listOf("ada@lumen.example" to false), rig.api.suggested)
        assertTrue("the server settings open", rig.form.manual)
        rig.mail.onChange { it.copy(inPort = "99a3x", inHost = "imap.lumen.example") }
        assertEquals("993", rig.form.inPort)
        assertEquals(993.toUShort(), MailForm.portOf(rig.form.inPort))
        assertEquals(0.toUShort(), MailForm.portOf("99999"))
        // Closed again, what was typed stays, and opening again looks nothing up.
        rig.mail.onManual()
        assertFalse(rig.form.manual)
        rig.mail.onManual()
        assertTrue(rig.form.manual)
        assertEquals("imap.lumen.example", rig.form.inHost)
        assertEquals(1, rig.api.suggested.size)
    }

    @Test
    fun aServerThatCantBeReachedShowsTheServersAgain() {
        val api = FakeMailApi().apply { results.add(MailAddResult.Unreachable("couldn't reach imap.lumen.example")) }
        val rig = MailRig(api)
        rig.typed()
        rig.mail.onNext()
        assertTrue("the server settings open", rig.form.manual)
        assertTrue(rig.form.notice.orEmpty().contains("couldn't reach"))
    }

    @Test
    fun aPasswordTheCoreAsksForIsHandedInAndItsMailComesAtOnce() {
        val rig = MailRig()
        rig.controller.mail.passwordNeeded(9u)
        assertEquals(PasswordAsk(9u, "ada@lumen.example"), rig.ui.password)
        // An account nobody has is not asked about.
        rig.mail.onPasswordDismiss()
        rig.controller.mail.passwordNeeded(99u)
        assertNull(rig.ui.password)
        rig.controller.mail.passwordNeeded(9u)
        rig.mail.onPasswordSubmit()
        assertTrue("nothing typed, nothing sent", rig.api.passwords.isEmpty())
        rig.mail.onPassword("new one")
        rig.mail.onPasswordSubmit()
        assertEquals(listOf(9uL to "new one"), rig.api.passwords)
        assertNull(rig.ui.password)
        assertEquals(listOf(9uL), rig.syncs)
        // Its server refused that one too: the question comes back saying so.
        rig.controller.mail.passwordNeeded(9u)
        rig.mail.onPassword("again")
        rig.mail.onPasswordSubmit()
        rig.controller.mail.passwordNeeded(9u)
        assertEquals(true, rig.ui.password?.refused)
    }

    @Test
    fun theAccountsListKeepsImapAccountsAndSaysTheySignInWithAPassword() {
        assertTrue(imapAda.signsInWithPassword)
        assertFalse(AccountItem(7u, "Ada", "ada@example.org", emptyList()).signsInWithPassword)
    }
}
