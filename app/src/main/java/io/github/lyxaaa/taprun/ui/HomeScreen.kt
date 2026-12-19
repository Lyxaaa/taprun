package io.github.lyxaaa.taprun.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.grid.GridCells
import androidx.compose.foundation.lazy.grid.GridItemSpan
import androidx.compose.foundation.lazy.grid.LazyVerticalGrid
import androidx.compose.foundation.lazy.grid.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.PlayArrow
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ElevatedCard
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.ExtendedFloatingActionButton
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.lyxaaa.taprun.ssh.Host
import io.github.lyxaaa.taprun.ssh.Hosts
import io.github.lyxaaa.taprun.ssh.RunManager
import io.github.lyxaaa.taprun.vault.Vault

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(navigate: (Route) -> Unit) {
    val hosts by Hosts.list.collectAsState()
    val run by RunManager.current.collectAsState()
    val ctx = LocalContext.current
    var confirm by remember { mutableStateOf<Pair<Host, String?>?>(null) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("TapRun") },
                actions = {
                    IconButton(onClick = { Vault.lock() }) { Icon(Icons.Filled.Lock, "Lock") }
                    IconButton(onClick = { navigate(Route.Settings) }) { Icon(Icons.Filled.Settings, "Settings") }
                },
            )
        },
        floatingActionButton = {
            ExtendedFloatingActionButton(
                onClick = { navigate(Route.Edit(null)) },
                icon = { Icon(Icons.Filled.Add, null) },
                text = { Text("Host") },
            )
        },
    ) { pad ->
        LazyVerticalGrid(
            columns = GridCells.Adaptive(160.dp),
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = pad.calculateTopPadding() + 4.dp, bottom = pad.calculateBottomPadding() + 96.dp),
            horizontalArrangement = Arrangement.spacedBy(12.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
            modifier = Modifier.fillMaxSize(),
        ) {
            run?.let { r ->
                item(span = { GridItemSpan(maxLineSpan) }) {
                    LastRunBanner(
                        r,
                        onOpen = { navigate(Route.Output) },
                        onCopy = { copyText(ctx, "TapRun result", r.resultText(), sensitive = true) },
                    )
                }
            }
            if (hosts.isEmpty()) {
                item(span = { GridItemSpan(maxLineSpan) }) {
                    Text(
                        "No hosts yet. Add one with the + button, then copy a script and tap its card.",
                        Modifier.padding(vertical = 32.dp),
                        style = MaterialTheme.typography.bodyLarge,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            items(hosts, key = { it.id }) { host ->
                HostCard(
                    host,
                    lastRun = run?.takeIf { it.hostId == host.id },
                    onTap = { confirm = host to readClipboard(ctx) },
                    onEdit = { navigate(Route.Edit(host)) },
                )
            }
        }
    }

    confirm?.let { (host, clip) ->
        RunDialog(
            host, clip,
            busy = run?.running == true,
            onRun = { script ->
                confirm = null
                if (RunManager.start(ctx, host, script)) navigate(Route.Output)
            },
            onDismiss = { confirm = null },
        )
    }
}

@Composable
private fun HostCard(host: Host, lastRun: RunManager.Run?, onTap: () -> Unit, onEdit: () -> Unit) {
    ElevatedCard(onClick = onTap, shape = RoundedCornerShape(20.dp), modifier = Modifier.fillMaxWidth().heightIn(min = 120.dp)) {
        Box(Modifier.fillMaxWidth()) {
            Column(Modifier.padding(start = 16.dp, top = 16.dp, end = 40.dp, bottom = 16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
                Text(host.name, style = MaterialTheme.typography.titleLarge, maxLines = 2, overflow = TextOverflow.Ellipsis)
                Text(
                    host.target, fontFamily = Mono, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                if (lastRun != null) StatusPill(lastRun)
            }
            IconButton(onClick = onEdit, modifier = Modifier.align(Alignment.TopEnd)) {
                Icon(Icons.Filled.Edit, "Edit ${host.name}", Modifier.size(18.dp), tint = MaterialTheme.colorScheme.onSurfaceVariant)
            }
        }
    }
}

@Composable
fun StatusPill(run: RunManager.Run) {
    val color = when {
        run.running -> MaterialTheme.colorScheme.primary
        run.ok -> OkGreen
        run.cancelled -> MaterialTheme.colorScheme.outline
        else -> MaterialTheme.colorScheme.error
    }
    Row(verticalAlignment = Alignment.CenterVertically) {
        if (run.running) {
            CircularProgressIndicator(Modifier.size(10.dp), strokeWidth = 2.dp)
        } else {
            Box(Modifier.size(10.dp).background(color, CircleShape))
        }
        Spacer(Modifier.width(6.dp))
        Text(run.status, style = MaterialTheme.typography.labelMedium, color = color)
    }
}

@Composable
private fun LastRunBanner(run: RunManager.Run, onOpen: () -> Unit, onCopy: () -> Unit) {
    Card(
        onClick = onOpen,
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        shape = RoundedCornerShape(20.dp),
    ) {
        Row(Modifier.fillMaxWidth().padding(start = 16.dp, end = 8.dp, top = 8.dp, bottom = 8.dp), verticalAlignment = Alignment.CenterVertically) {
            Column(Modifier.weight(1f)) {
                Text("Last run · ${run.hostName}", style = MaterialTheme.typography.titleSmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Row(verticalAlignment = Alignment.CenterVertically) {
                    StatusPill(run)
                    Text("  ·  ${run.seconds}", style = MaterialTheme.typography.labelMedium, color = MaterialTheme.colorScheme.onSurfaceVariant)
                }
            }
            FilledTonalButton(onClick = onCopy, enabled = !run.running) { Text("Copy result") }
        }
    }
}

@Composable
private fun RunDialog(host: Host, clip: String?, busy: Boolean, onRun: (String) -> Unit, onDismiss: () -> Unit) {
    val script = clip?.let { RunManager.normalise(it) }
    val lines = script?.trimEnd('\n')?.lines()
    AlertDialog(
        onDismissRequest = onDismiss,
        icon = { Icon(Icons.Filled.PlayArrow, null) },
        title = { Text("Run on ${host.name}?") },
        text = {
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(host.target, fontFamily = Mono, fontSize = 12.sp, color = MaterialTheme.colorScheme.onSurfaceVariant)
                when {
                    busy -> Text("Another script is still running. Wait for it to finish or cancel it first.")
                    lines == null -> Text("The clipboard is empty. Copy a script first.")
                    else -> {
                        Text("${lines.size} line${if (lines.size == 1) "" else "s"} from the clipboard:", style = MaterialTheme.typography.labelLarge)
                        Box(
                            Modifier.fillMaxWidth().heightIn(max = 260.dp)
                                .background(Color.Black.copy(alpha = 0.06f), RoundedCornerShape(12.dp))
                                .verticalScroll(rememberScrollState()).padding(10.dp),
                        ) {
                            Text(lines.take(200).joinToString("\n"), fontFamily = Mono, fontSize = 11.sp, lineHeight = 14.sp)
                        }
                        if (lines.size > 200) Text("…and ${lines.size - 200} more lines", style = MaterialTheme.typography.labelSmall)
                    }
                }
            }
        },
        confirmButton = {
            if (!busy && script != null) {
                Button(onClick = { onRun(script) }) { Text("Run") }
            }
        },
        dismissButton = { TextButton(onClick = onDismiss) { Text(if (busy || script == null) "Close" else "Cancel") } },
    )
}
