package io.github.lyxaaa.taprun.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.lyxaaa.taprun.ssh.RunManager

private const val MAX_SHOWN = 200_000

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun OutputScreen(back: () -> Unit) {
    val run by RunManager.current.collectAsState()
    val ctx = LocalContext.current
    val scroll = rememberScrollState()
    val r = run
    if (r == null) {
        LaunchedEffect(Unit) { back() }
        return
    }
    LaunchedEffect(r.output.length) { scroll.scrollTo(scroll.maxValue) }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = { IconButton(onClick = back) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
                title = {
                    Column {
                        Text(r.hostName, style = MaterialTheme.typography.titleLarge)
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            StatusPill(r)
                            Text("  ·  ${r.seconds}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                        }
                    }
                },
            )
        },
        bottomBar = {
            Surface(tonalElevation = 3.dp) {
                Row(
                    Modifier.fillMaxWidth().navigationBarsPadding().padding(16.dp),
                    horizontalArrangement = Arrangement.spacedBy(12.dp),
                ) {
                    if (r.running) {
                        OutlinedButton(onClick = { RunManager.cancel() }, modifier = Modifier.height(52.dp)) { Text("Cancel") }
                    }
                    Button(
                        onClick = { copyText(ctx, "TapRun result", r.resultText(), sensitive = true) },
                        enabled = !r.running,
                        modifier = Modifier.weight(1f).height(52.dp),
                    ) { Text("Copy result") }
                }
            }
        },
    ) { pad ->
        Column(Modifier.fillMaxSize().padding(pad).padding(horizontal = 12.dp)) {
            r.hostKey?.let { hk ->
                val changed = hk.expectedFingerprint != null
                Card(
                    colors = CardDefaults.cardColors(
                        containerColor = if (changed) MaterialTheme.colorScheme.errorContainer else MaterialTheme.colorScheme.tertiaryContainer,
                    ),
                    modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
                ) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Icon(Icons.Filled.Warning, null)
                            Text(
                                if (changed) "  Host key changed!" else "  First connection",
                                style = MaterialTheme.typography.titleMedium,
                            )
                        }
                        if (changed) {
                            Text("The server's key doesn't match the one you trusted. This could be a reinstall, or someone intercepting the connection. Nothing was sent.")
                            Text("Expected ${hk.expectedFingerprint}", fontFamily = Mono, fontSize = 12.sp)
                            Text("Got      ${hk.fingerprint}", fontFamily = Mono, fontSize = 12.sp)
                            Text("If you're sure it's legitimate, edit the host and tap \"Forget host key\".")
                        } else {
                            Text("Check this matches the server (on it: ssh-keygen -lf /etc/ssh/ssh_host_${hk.type.removePrefix("ssh-").substringBefore('-')}_key.pub):")
                            Text("${hk.type}\n${hk.fingerprint}", fontFamily = Mono, fontSize = 12.sp)
                            Button(onClick = { RunManager.trustAndRerun(ctx) }) { Text("Trust and run") }
                        }
                    }
                }
            }
            if (r.error != null && r.hostKey == null) {
                Card(
                    colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
                    modifier = Modifier.fillMaxWidth().padding(vertical = 8.dp),
                ) { Text(r.error, Modifier.padding(16.dp), color = MaterialTheme.colorScheme.onErrorContainer) }
            }
            SelectionContainer(Modifier.weight(1f).fillMaxWidth().verticalScroll(scroll)) {
                val shown = if (r.output.length > MAX_SHOWN) "… (showing the end; Copy result has everything)\n" + r.output.takeLast(MAX_SHOWN) else r.output
                Text(
                    shown.ifEmpty { if (r.running) "Connecting…" else "(no output)" },
                    fontFamily = Mono, fontSize = 12.sp, lineHeight = 16.sp,
                    modifier = Modifier.padding(vertical = 8.dp),
                )
            }
        }
    }
}
