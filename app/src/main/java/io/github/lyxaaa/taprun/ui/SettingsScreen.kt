package io.github.lyxaaa.taprun.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.lyxaaa.taprun.NfcBus
import io.github.lyxaaa.taprun.vault.Vault
import java.text.DateFormat
import java.util.Date

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(back: () -> Unit) {
    val keys by Vault.keys.collectAsState()
    val active by Vault.activeKey.collectAsState()
    val ctx = LocalContext.current
    var addKey by rememberSaveable { mutableStateOf(false) }
    var confirmReset by rememberSaveable { mutableStateOf(false) }
    var removeError by remember { mutableStateOf<String?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = { IconButton(onClick = back) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
                title = { Text("Settings") },
            )
        },
    ) { pad ->
        Column(
            Modifier.fillMaxSize().padding(pad).verticalScroll(rememberScrollState()).padding(horizontal = 16.dp).navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Text("Security keys and their SSH keys", style = MaterialTheme.typography.titleMedium)
            Text(
                "Each security key gives its own SSH key. Put every line in ~/.ssh/authorized_keys for the user each card logs in as. " +
                    "To revoke a lost key, delete its line there.",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            FilledTonalButton(
                onClick = { copyText(ctx, "TapRun public keys", keys.joinToString("\n", postfix = "\n") { it.authorizedKey }, sensitive = false) },
                modifier = Modifier.fillMaxWidth(),
            ) { Text("Copy all public keys") }

            keys.forEach { key ->
                val isActive = key.credentialId.contentEquals(active?.credentialId)
                ElevatedCard(Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                        Row {
                            Column(Modifier.weight(1f)) {
                                Text(key.label + if (isActive) "  (unlocked with this)" else "", style = MaterialTheme.typography.titleSmall)
                                Text(
                                    "Added " + DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(key.added)),
                                    style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            if (keys.size > 1 && !isActive) {
                                IconButton(onClick = {
                                    removeError = runCatching { Vault.removeKey(key) }.exceptionOrNull()?.message
                                }) { Icon(Icons.Filled.Delete, "Remove ${key.label}") }
                            }
                        }
                        Text(key.fingerprint, fontFamily = Mono, fontSize = 11.sp)
                        Text(key.authorizedKey, fontFamily = Mono, fontSize = 11.sp, lineHeight = 14.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        TextButton(onClick = { copyText(ctx, "TapRun public key", key.authorizedKey + "\n", sensitive = false) }) { Text("Copy") }
                    }
                }
            }
            removeError?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            OutlinedButton(onClick = { addKey = true }, modifier = Modifier.fillMaxWidth()) { Text("Add a backup security key") }

            HorizontalDivider(Modifier.padding(vertical = 8.dp))
            Text("Privacy", style = MaterialTheme.typography.titleMedium)
            Text(
                "SSH keys are recomputed by your security key at each unlock and wiped from memory when the screen turns off. " +
                    "This phone stores only key names, credential IDs, public keys and your host list. " +
                    "TapRun connects to nothing except the hosts you add.",
                style = MaterialTheme.typography.bodyMedium, color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            HorizontalDivider(Modifier.padding(vertical = 8.dp))
            TextButton(onClick = { confirmReset = true }) { Text("Reset TapRun…", color = MaterialTheme.colorScheme.error) }
            Spacer(Modifier.height(24.dp))
        }
    }

    if (addKey) AddKeyDialog(onDone = { addKey = false })

    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("Reset TapRun?") },
            text = { Text("Forgets every enrolled security key. You'll set up again and get new SSH keys (old public keys stop working). Host cards are kept.") },
            confirmButton = { Button(onClick = { confirmReset = false; Vault.reset() }) { Text("Reset") } },
            dismissButton = { TextButton(onClick = { confirmReset = false }) { Text("Cancel") } },
        )
    }
}

@Composable
private fun AddKeyDialog(onDone: () -> Unit) {
    var label by rememberSaveable { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    var started by rememberSaveable { mutableStateOf(false) }
    var success by remember { mutableStateOf(false) }
    val status by NfcBus.status.collectAsState()
    DisposableEffect(Unit) { onDispose { NfcBus.cancel() } }
    LaunchedEffect(success) { if (success) onDone() }

    AlertDialog(
        onDismissRequest = onDone,
        title = { Text("Add a backup key") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
                val failed = status as? NfcBus.Status.Failed
                if (!started || failed?.retry == false) {
                    if (failed != null && started) Text(failed.message, color = MaterialTheme.colorScheme.error)
                    OutlinedTextField(label, { label = it }, label = { Text("Key name") }, singleLine = true, modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(
                        pin, { pin = it }, label = { Text("PIN (only if it has one)") }, singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password, autoCorrectEnabled = false,
                    capitalization = KeyboardCapitalization.None,
                ),
                        modifier = Modifier.fillMaxWidth(),
                    )
                } else if (status != NfcBus.Status.Idle) {
                    KeyPrompt(idleText = "Hold the NEW security key to your phone")
                }
            }
        },
        confirmButton = {
            if (!started || (status as? NfcBus.Status.Failed)?.retry == false) {
                Button(onClick = {
                    started = true
                    NfcBus.request { ctap ->
                        Vault.enroll(ctap, label, pin.ifEmpty { null })
                        success = true
                    }
                }) { Text("Continue") }
            }
        },
        dismissButton = { TextButton(onClick = onDone) { Text("Cancel") } },
    )
}
