// SPDX-FileCopyrightText: MailCraft contributors
// SPDX-License-Identifier: MIT OR Apache-2.0
@file:OptIn(ExperimentalLayoutApi::class)
@file:Suppress("MaxLineLength", "TooManyFunctions")

package work.mailcraft.android

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedCard
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.semantics.stateDescription
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.window.Dialog

private val Gutter = 16.dp
private val Gap = 12.dp
private val Spinner = 28.dp
private val ChipGap = 8.dp
private val PortWidth = 112.dp

/** Add Account's first step: which service to connect, by name (never a provider's logo). */
@Composable
internal fun ServiceChoice(texts: Texts, onService: (AccountService) -> Unit) {
    Text(texts.t("Which account do you want to add?"), style = MaterialTheme.typography.titleMedium)
    AccountService.entries.forEach { service ->
        OutlinedCard(onClick = { onService(service) }, modifier = Modifier.fillMaxWidth()) {
            Column(modifier = Modifier.padding(Gutter), verticalArrangement = Arrangement.spacedBy(ChipGap / 2)) {
                Text(service.label(texts), style = MaterialTheme.typography.titleSmall)
                Text(service.description(texts), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

/**
 * Add Account for an account that signs in with a password, on one page: the address, the name, the
 * password, and the server settings folded under it until the owner opens them (or a lookup needs them).
 */
@Composable
internal fun MailAccountForm(texts: Texts, form: MailForm, actions: MailActions) {
    val enabled = !form.busy
    Text(form.chosen.label(texts), style = MaterialTheme.typography.titleMedium)
    Field(texts.t("Email address"), form.email, enabled = enabled, keyboard = KeyboardType.Email) { v -> actions.onChange { it.copy(email = v) } }
    Field(texts.t("Your name (optional)"), form.name, enabled = enabled, supporting = texts.t("What people see on the mail you send.")) { v -> actions.onChange { it.copy(name = v) } }
    // (The user name goes before the password, as a sign-in asks for them; it is only shown with the server settings.)
    if (form.manual) {
        Field(texts.t("User name"), form.username, enabled = enabled, supporting = texts.t("Usually your email address.")) { v -> actions.onChange { it.copy(username = v) } }
    }
    PasswordField(texts, form.password, enabled = enabled, appPassword = form.appPassword) { v -> actions.onChange { it.copy(password = v) } }
    ServerSettingsToggle(texts, form, actions)
    if (form.manual) ServerSettings(texts, form, actions)
    Status(texts, form, actions)
    Button(
        onClick = if (form.manual) actions.onConnect else actions.onNext,
        enabled = enabled && form.canGoOn,
        modifier = Modifier.fillMaxWidth(),
    ) { Text(texts.t("Connect")) }
    TextButton(onClick = actions.onClose, enabled = enabled) { Text(texts.t("Choose another service")) }
    if (!form.manual) {
        Text(
            texts.t("Connect looks up your provider's servers. Only the part of your address after the @ is sent for that, never your name or password."),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}

/** The row that opens or closes the server settings, its arrow pointing down while they are open. */
@Composable
private fun ServerSettingsToggle(texts: Texts, form: MailForm, actions: MailActions) {
    val label = texts.t("Server settings")
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(enabled = !form.busy, role = Role.Button, onClickLabel = label, onClick = actions.onManual)
            .semantics { stateDescription = if (form.manual) texts.t("Open") else texts.t("Closed") }
            .padding(vertical = ChipGap),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.spacedBy(ChipGap),
    ) {
        Icon(AppIcons.Next, contentDescription = null, modifier = Modifier.rotate(if (form.manual) OPEN_TURN else 0f))
        Column(modifier = Modifier.weight(1f)) {
            Text(label, style = MaterialTheme.typography.titleSmall)
            Text(
                texts.t("IMAP and SMTP servers, ports and encryption. Most providers are found by themselves."),
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

private const val OPEN_TURN = 90f

/** The servers, as the owner sets them by hand. */
@Composable
private fun ServerSettings(texts: Texts, form: MailForm, actions: MailActions) {
    val enabled = !form.busy
    if (form.service.isNotBlank()) {
        Text(texts.t("Settings for {name}").replace("{name}", form.service), style = MaterialTheme.typography.bodyMedium)
    }
    Text(texts.t("Incoming mail (IMAP)"), style = MaterialTheme.typography.titleSmall)
    ServerFields(texts, form.inHost, form.inPort, form.inSecurity, enabled, onHost = { v -> actions.onChange { it.copy(inHost = v) } }, onPort = { v -> actions.onChange { it.copy(inPort = v) } }) { s ->
        actions.onChange { it.copy(inSecurity = s, inPort = usualPort(it.inPort, s, IMAP_PORTS)) }
    }
    Text(texts.t("Outgoing mail (SMTP)"), style = MaterialTheme.typography.titleSmall)
    ServerFields(texts, form.outHost, form.outPort, form.outSecurity, enabled, onHost = { v -> actions.onChange { it.copy(outHost = v) } }, onPort = { v -> actions.onChange { it.copy(outPort = v) } }) { s ->
        actions.onChange { it.copy(outSecurity = s, outPort = usualPort(it.outPort, s, SMTP_PORTS)) }
    }
    Row(modifier = Modifier.fillMaxWidth(), verticalAlignment = Alignment.CenterVertically) {
        Text(texts.t("The outgoing server doesn't need a sign-in"), style = MaterialTheme.typography.bodyLarge, modifier = Modifier.weight(1f))
        Switch(checked = form.outNoSignIn, onCheckedChange = { on -> actions.onChange { it.copy(outNoSignIn = on) } }, enabled = enabled)
    }
    Text(
        texts.t("MailCraft only connects over an encrypted connection. Leave the outgoing server empty for an account that only receives."),
        style = MaterialTheme.typography.bodySmall,
        color = MaterialTheme.colorScheme.onSurfaceVariant,
    )
}

/** Where the last try stands, just above the button: the question about outside servers, why it ended, or the wait. */
@Composable
private fun Status(texts: Texts, form: MailForm, actions: MailActions) {
    if (form.outside.isNotEmpty()) OutsideQuestion(texts, form, actions)
    form.notice?.let { NoticeCard(it) }
    if (form.busy) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(Gap)) {
            CircularProgressIndicator(modifier = Modifier.size(Spinner))
            Text(texts.t("Checking your account with its servers…"), modifier = Modifier.weight(1f))
        }
    }
}

/** A host, a port and the encryption of one server. */
@Composable
@Suppress("LongParameterList")
private fun ServerFields(
    texts: Texts,
    host: String,
    port: String,
    security: ServerSecurity,
    enabled: Boolean,
    onHost: (String) -> Unit,
    onPort: (String) -> Unit,
    onSecurity: (ServerSecurity) -> Unit,
) {
    Row(horizontalArrangement = Arrangement.spacedBy(ChipGap)) {
        OutlinedTextField(
            value = host,
            onValueChange = onHost,
            modifier = Modifier.weight(1f),
            label = { Text(texts.t("Server")) },
            singleLine = true,
            enabled = enabled,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri),
        )
        OutlinedTextField(
            value = if (port == "0") "" else port,
            onValueChange = onPort,
            modifier = Modifier.width(PortWidth),
            label = { Text(texts.t("Port")) },
            singleLine = true,
            enabled = enabled,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
        )
    }
    FlowRow(horizontalArrangement = Arrangement.spacedBy(ChipGap)) {
        ServerSecurity.entries.forEach { s ->
            FilterChip(selected = security == s, onClick = { onSecurity(s) }, enabled = enabled, label = { Text(s.label(texts)) })
        }
    }
}

/** The port that goes with the encryption chosen, when the port was the usual one of the other. */
private fun usualPort(port: String, security: ServerSecurity, usual: Pair<String, String>): String = when {
    port.isBlank() || port == "0" || port == usual.first || port == usual.second -> if (security == ServerSecurity.Tls) usual.first else usual.second
    else -> port
}

private val IMAP_PORTS = "993" to "143"
private val SMTP_PORTS = "465" to "587"

@Composable
@Suppress("LongParameterList")
private fun Field(
    label: String,
    value: String,
    enabled: Boolean,
    keyboard: KeyboardType = KeyboardType.Text,
    supporting: String? = null,
    onChange: (String) -> Unit,
) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        modifier = Modifier.fillMaxWidth(),
        label = { Text(label) },
        supportingText = supporting?.let { { Text(it) } },
        singleLine = true,
        enabled = enabled,
        keyboardOptions = KeyboardOptions(keyboardType = keyboard),
    )
}

@Composable
private fun PasswordField(texts: Texts, value: String, enabled: Boolean, appPassword: Boolean, onChange: (String) -> Unit) {
    OutlinedTextField(
        value = value,
        onValueChange = onChange,
        modifier = Modifier.fillMaxWidth(),
        label = { Text(texts.t("Password")) },
        supportingText = if (appPassword) {
            { Text(texts.t("This provider wants an app password, made in your account's security settings.")) }
        } else {
            null
        },
        singleLine = true,
        enabled = enabled,
        visualTransformation = PasswordVisualTransformation(),
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
    )
}

/** Asked before the password goes to servers outside the address's domain. */
@Composable
private fun OutsideQuestion(texts: Texts, form: MailForm, actions: MailActions) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh)) {
        Column(modifier = Modifier.padding(Gutter), verticalArrangement = Arrangement.spacedBy(Gap)) {
            Text(texts.t("Send your password to these servers?"), style = MaterialTheme.typography.titleSmall)
            form.outside.forEach { Text(it, style = MaterialTheme.typography.labelLarge) }
            Text(
                texts.t("They aren't in your address's own domain. Go on only if your provider told you to use them."),
                style = MaterialTheme.typography.bodyMedium,
            )
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = actions.onBack) { Text(texts.t("Cancel")) }
                TextButton(onClick = actions.onAllowOutside) { Text(texts.t("Use these servers")) }
            }
        }
    }
}

/** The password an account's server refused, asked for again. */
@Composable
internal fun PasswordCard(texts: Texts, ask: PasswordAsk, actions: MailActions) {
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceContainerHigh)) {
        Column(modifier = Modifier.padding(Gutter), verticalArrangement = Arrangement.spacedBy(Gap)) {
            Text(texts.t("Enter your password"), style = MaterialTheme.typography.titleMedium)
            Text(ask.email, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
            Text(
                texts.t("The mail server needs this account's password to send and receive. It is kept in this phone's secure store."),
                style = MaterialTheme.typography.bodyMedium,
            )
            OutlinedTextField(
                value = ask.password,
                onValueChange = actions.onPassword,
                modifier = Modifier.fillMaxWidth(),
                label = { Text(texts.t("Password")) },
                singleLine = true,
                enabled = !ask.busy,
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            )
            if (ask.refused) {
                Text(texts.t("The server didn't accept that password. Try again."), style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.error)
            }
            Row(modifier = Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.End) {
                TextButton(onClick = actions.onPasswordDismiss, enabled = !ask.busy) { Text(texts.t("Not now")) }
                TextButton(onClick = actions.onPasswordSubmit, enabled = !ask.busy && ask.password.isNotEmpty()) { Text(texts.t("Sign in")) }
            }
        }
    }
}

@Composable
internal fun PasswordDialog(texts: Texts, ask: PasswordAsk, actions: MailActions) {
    Dialog(onDismissRequest = { if (!ask.busy) actions.onPasswordDismiss() }) {
        Box(modifier = Modifier.verticalScroll(rememberScrollState())) { PasswordCard(texts, ask, actions) }
    }
}
