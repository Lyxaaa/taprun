package io.github.lyxaaa.taprun.ui

import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.BackHandler
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawingPadding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.scale
import androidx.compose.ui.platform.LocalClipboardManager
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.AnnotatedString
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import io.github.lyxaaa.taprun.MainActivity
import io.github.lyxaaa.taprun.NfcBus
import io.github.lyxaaa.taprun.ssh.Host
import io.github.lyxaaa.taprun.vault.Vault

sealed interface Route {
    data object Home : Route
    data object Output : Route
    data object Settings : Route
    data class Edit(val host: Host?) : Route
}

@Composable
fun AppRoot() {
    val state by Vault.state.collectAsState()
    Surface(Modifier.fillMaxSize(), color = MaterialTheme.colorScheme.background) {
        when (state) {
            Vault.State.EMPTY -> SetupScreen()
            Vault.State.LOCKED -> LockedScreen()
            Vault.State.UNLOCKED -> Unlocked()
        }
    }
}

@Composable
private fun Unlocked() {
    var route by remember { mutableStateOf<Route>(Route.Home) }
    BackHandler(enabled = route != Route.Home) { route = Route.Home }
    when (val r = route) {
        Route.Home -> HomeScreen(navigate = { route = it })
        Route.Output -> OutputScreen(back = { route = Route.Home })
        Route.Settings -> SettingsScreen(back = { route = Route.Home })
        is Route.Edit -> HostEditor(r.host, back = { route = Route.Home })
    }
}

@Composable
private fun LockedScreen() {
    DisposableEffect(Unit) {
        NfcBus.request { Vault.unlock(it) }
        onDispose { NfcBus.cancel() }
    }
    Column(
        Modifier.fillMaxSize().safeDrawingPadding().padding(24.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.Center,
    ) {
        Text("TapRun", style = MaterialTheme.typography.headlineMedium)
        Spacer(Modifier.height(32.dp))
        KeyPrompt(idleText = "Hold your security key to the back of your phone to unlock")
    }
}

@Composable
private fun SetupScreen() {
    var label by rememberSaveable { mutableStateOf("") }
    var pin by remember { mutableStateOf("") }
    val status by NfcBus.status.collectAsState()
    DisposableEffect(Unit) { onDispose { NfcBus.cancel() } }

    Column(
        Modifier.fillMaxSize().safeDrawingPadding().imePadding().verticalScroll(rememberScrollState()).padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        Spacer(Modifier.height(24.dp))
        Text("Welcome to TapRun", style = MaterialTheme.typography.headlineMedium)
        Text(
            "Run scripts from your clipboard on your servers over SSH, unlocked by a FIDO2 security key over NFC.",
            style = MaterialTheme.typography.bodyLarge,
        )
        Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text("How it works", style = MaterialTheme.typography.titleSmall)
                Text("• Your SSH key is computed by the security key each time you unlock. It's never saved on this phone.")
                Text("• It stays in memory until the screen turns off, then it's wiped.")
                Text("• TapRun only talks to the servers you add. No accounts, no cloud, no analytics.")
            }
        }
        val failed = status as? NfcBus.Status.Failed
        if (status == NfcBus.Status.Idle || failed?.retry == false) {
            if (failed != null) FailureCard(failed, retryHint = false)
            OutlinedTextField(
                value = label, onValueChange = { label = it }, singleLine = true,
                label = { Text("Key name (optional)") }, placeholder = { Text("e.g. YubiKey 5") },
                modifier = Modifier.fillMaxWidth(),
            )
            OutlinedTextField(
                value = pin, onValueChange = { pin = it }, singleLine = true,
                label = { Text("Security key PIN (only if it has one)") },
                visualTransformation = PasswordVisualTransformation(),
                keyboardOptions = KeyboardOptions(
                    keyboardType = KeyboardType.Password, autoCorrectEnabled = false,
                    capitalization = KeyboardCapitalization.None,
                ),
                modifier = Modifier.fillMaxWidth(),
            )
            Button(
                onClick = { NfcBus.request { Vault.enroll(it, label, pin.ifEmpty { null }) } },
                modifier = Modifier.fillMaxWidth().height(52.dp),
            ) { Text("Set up with security key") }
        } else {
            KeyPrompt(idleText = "Hold your security key to the back of your phone")
            TextButton(onClick = { NfcBus.cancel() }, modifier = Modifier.align(Alignment.CenterHorizontally)) { Text("Cancel") }
        }
    }
}

/** The "tap your key" visual: pulsing while waiting, spinner while talking to the key, error if it failed. */
@Composable
fun KeyPrompt(idleText: String) {
    val status by NfcBus.status.collectAsState()
    val nfc by MainActivity.nfcState.collectAsState()
    val ctx = LocalContext.current
    val pulse by rememberInfiniteTransition(label = "pulse").animateFloat(
        initialValue = 0.92f, targetValue = 1.08f,
        animationSpec = infiniteRepeatable(tween(900), RepeatMode.Reverse), label = "scale",
    )
    Column(Modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally, verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Box(
            Modifier.size(120.dp).scale(if (status == NfcBus.Status.Working) 1f else pulse)
                .background(MaterialTheme.colorScheme.primaryContainer, CircleShape),
            contentAlignment = Alignment.Center,
        ) {
            if (status == NfcBus.Status.Working) {
                CircularProgressIndicator(Modifier.size(56.dp))
            } else {
                Icon(Icons.Filled.Lock, null, Modifier.size(52.dp), tint = MaterialTheme.colorScheme.onPrimaryContainer)
            }
        }
        when {
            nfc == MainActivity.NfcState.MISSING -> Text("This phone has no NFC.", color = MaterialTheme.colorScheme.error)
            nfc == MainActivity.NfcState.OFF -> {
                Text("NFC is off.", color = MaterialTheme.colorScheme.error)
                Button(onClick = { ctx.startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) }) { Text("Turn on NFC") }
            }
            else -> {
                val s = status
                Text(
                    when (s) {
                        NfcBus.Status.Working -> "Keep holding…"
                        else -> idleText
                    },
                    style = MaterialTheme.typography.titleMedium, textAlign = TextAlign.Center,
                )
                if (s is NfcBus.Status.Failed) FailureCard(s, retryHint = s.retry)
            }
        }
    }
}

/** A security-key error, with "Copy details" so the exact exchange can be reported. */
@Composable
fun FailureCard(failed: NfcBus.Status.Failed, retryHint: Boolean) {
    val clipboard = LocalClipboardManager.current
    Card(colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer)) {
        Column(Modifier.padding(16.dp).fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
            Text(
                failed.message + if (retryHint) "\nTap again to retry." else "",
                color = MaterialTheme.colorScheme.onErrorContainer, textAlign = TextAlign.Center,
            )
            if (failed.details.isNotEmpty()) {
                TextButton(onClick = { clipboard.setText(AnnotatedString(failed.details)) }) { Text("Copy details") }
            }
        }
    }
}
