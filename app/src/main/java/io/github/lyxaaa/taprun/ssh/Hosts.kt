package io.github.lyxaaa.taprun.ssh

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.UUID

/**
 * One card. [command] runs on the server with the script on its stdin — e.g. the default
 * (bash, else sh) or `pct exec 101 -- bash -s` to reach a Proxmox container through its host.
 * [hostKey] is the server's pinned host key (base64 SSH blob), set on first connect after you
 * confirm its fingerprint.
 */
data class Host(
    val id: String = UUID.randomUUID().toString(),
    val name: String,
    val address: String,
    val port: Int = 22,
    val user: String = "root",
    val command: String = Hosts.DEFAULT_COMMAND,
    val hostKeyType: String? = null,
    val hostKey: String? = null,
) {
    val target: String get() = "$user@$address" + if (port != 22) ":$port" else ""
}

object Hosts {
    const val DEFAULT_COMMAND = "exec \"\$(command -v bash || command -v sh)\" -s"

    private lateinit var file: File
    private val _list = MutableStateFlow<List<Host>>(emptyList())
    val list: StateFlow<List<Host>> = _list

    fun init(context: Context) {
        file = File(context.noBackupFilesDir, "hosts.json")
        _list.value = runCatching { load() }.getOrDefault(emptyList())
    }

    fun get(id: String): Host? = _list.value.firstOrNull { it.id == id }

    @Synchronized
    fun upsert(host: Host) {
        val cur = _list.value
        save(if (cur.any { it.id == host.id }) cur.map { if (it.id == host.id) host else it } else cur + host)
    }

    @Synchronized
    fun delete(id: String) = save(_list.value.filterNot { it.id == id })

    @Synchronized
    fun pinHostKey(id: String, type: String, blob: String) {
        get(id)?.let { upsert(it.copy(hostKeyType = type, hostKey = blob)) }
    }

    @Synchronized
    fun forgetHostKey(id: String) {
        get(id)?.let { upsert(it.copy(hostKeyType = null, hostKey = null)) }
    }

    private fun load(): List<Host> {
        if (!file.exists()) return emptyList()
        val arr = JSONArray(file.readText())
        return (0 until arr.length()).map {
            val o = arr.getJSONObject(it)
            Host(
                id = o.getString("id"),
                name = o.getString("name"),
                address = o.getString("address"),
                port = o.optInt("port", 22),
                user = o.optString("user", "root"),
                command = o.optString("command", DEFAULT_COMMAND),
                hostKeyType = o.optString("hostKeyType").ifEmpty { null },
                hostKey = o.optString("hostKey").ifEmpty { null },
            )
        }
    }

    private fun save(hosts: List<Host>) {
        val arr = JSONArray(
            hosts.map {
                JSONObject()
                    .put("id", it.id).put("name", it.name).put("address", it.address)
                    .put("port", it.port).put("user", it.user).put("command", it.command)
                    .put("hostKeyType", it.hostKeyType ?: "").put("hostKey", it.hostKey ?: "")
            },
        )
        val tmp = File(file.parentFile, file.name + ".tmp")
        tmp.writeText(arr.toString(2))
        tmp.renameTo(file)
        _list.value = hosts
    }
}
