package io.github.lyxaaa.taprun.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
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
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import io.github.lyxaaa.taprun.ssh.Host
import io.github.lyxaaa.taprun.ssh.Hosts
import io.github.lyxaaa.taprun.vault.SshKey
import java.util.Base64

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HostEditor(initial: Host?, back: () -> Unit) {
    val hosts by Hosts.list.collectAsState()
    val live = initial?.let { h -> hosts.firstOrNull { it.id == h.id } } ?: initial
    var name by rememberSaveable { mutableStateOf(initial?.name ?: "") }
    var address by rememberSaveable { mutableStateOf(initial?.address ?: "") }
    var port by rememberSaveable { mutableStateOf((initial?.port ?: 22).toString()) }
    var user by rememberSaveable { mutableStateOf(initial?.user ?: "root") }
    var command by rememberSaveable { mutableStateOf(initial?.command ?: Hosts.DEFAULT_COMMAND) }
    var confirmDelete by rememberSaveable { mutableStateOf(false) }

    val portNum = port.toIntOrNull()
    val valid = name.isNotBlank() && address.isNotBlank() && user.isNotBlank() && command.isNotBlank() && portNum != null && portNum in 1..65535

    fun save() {
        val base = live ?: Host(name = name, address = address)
        val addressChanged = live != null && (live.address != address.trim() || live.port != portNum)
        Hosts.upsert(
            base.copy(
                name = name.trim(), address = address.trim(), port = portNum!!, user = user.trim(), command = command.trim(),
                // A different server means a different host key: drop the pin.
                hostKeyType = if (addressChanged) null else base.hostKeyType,
                hostKey = if (addressChanged) null else base.hostKey,
            ),
        )
        back()
    }

    Scaffold(
        topBar = {
            TopAppBar(
                navigationIcon = { IconButton(onClick = back) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Back") } },
                title = { Text(if (initial == null) "Add host" else "Edit host") },
                actions = { TextButton(onClick = ::save, enabled = valid) { Text("Save") } },
            )
        },
    ) { pad ->
        Column(
            Modifier.fillMaxSize().padding(pad).imePadding().verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp).navigationBarsPadding(),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            OutlinedTextField(name, { name = it }, label = { Text("Name") }, placeholder = { Text("e.g. Proxmox") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            Row {
                OutlinedTextField(address, { address = it }, label = { Text("Address") }, placeholder = { Text("192.168.1.10 or host.lan") }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri), modifier = Modifier.weight(1f))
                OutlinedTextField(port, { port = it.filter(Char::isDigit).take(5) }, label = { Text("Port") }, singleLine = true,
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number), modifier = Modifier.padding(start = 8.dp).width(96.dp))
            }
            OutlinedTextField(user, { user = it }, label = { Text("User") }, singleLine = true, modifier = Modifier.fillMaxWidth())
            OutlinedTextField(
                command, { command = it }, label = { Text("Remote command") }, minLines = 2,
                supportingText = {
                    Text("The script is sent to this command's input. Default: bash (or sh). For a Proxmox container via its host: pct exec 101 -- bash -s")
                },
                textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = Mono, fontSize = 13.sp),
                modifier = Modifier.fillMaxWidth(),
            )
            if (live?.hostKey != null) {
                Text("Trusted host key", style = MaterialTheme.typography.titleSmall)
                Text(
                    "${live.hostKeyType}\n${SshKey.fingerprint(Base64.getDecoder().decode(live.hostKey))}",
                    fontFamily = Mono, fontSize = 12.sp,
                )
                OutlinedButton(onClick = { Hosts.forgetHostKey(live.id) }) { Text("Forget host key") }
            }
            if (initial != null) {
                TextButton(onClick = { confirmDelete = true }) { Text("Delete host", color = MaterialTheme.colorScheme.error) }
            }
        }
    }

    if (confirmDelete && initial != null) {
        AlertDialog(
            onDismissRequest = { confirmDelete = false },
            title = { Text("Delete ${initial.name}?") },
            confirmButton = { Button(onClick = { Hosts.delete(initial.id); back() }) { Text("Delete") } },
            dismissButton = { TextButton(onClick = { confirmDelete = false }) { Text("Cancel") } },
        )
    }
}
