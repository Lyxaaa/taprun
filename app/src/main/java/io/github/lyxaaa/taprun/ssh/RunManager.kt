package io.github.lyxaaa.taprun.ssh

import android.content.Context
import android.content.Intent
import android.os.SystemClock
import io.github.lyxaaa.taprun.RunService
import io.github.lyxaaa.taprun.vault.Vault
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.userauth.UserAuthException
import java.net.ConnectException
import java.net.NoRouteToHostException
import java.net.SocketTimeoutException
import java.net.UnknownHostException
import kotlin.concurrent.thread

/** Runs one script at a time and holds the last result. */
object RunManager {
    data class Run(
        val hostId: String,
        val hostName: String,
        val target: String,
        val output: String = "",
        val running: Boolean = true,
        val exitStatus: Int? = null,
        val exitSignal: String? = null,
        val error: String? = null,
        val hostKey: HostKeyException? = null,
        val cancelled: Boolean = false,
        val truncated: Boolean = false,
        val elapsedMs: Long = 0,
    ) {
        val ok: Boolean get() = !running && error == null && exitStatus == 0
        val status: String
            get() = when {
                running -> "running"
                cancelled -> "cancelled"
                error != null -> "failed"
                exitSignal != null -> "signal $exitSignal"
                exitStatus != null -> "exit $exitStatus"
                else -> "ended"
            }
        val seconds: String get() = "%.1f s".format(elapsedMs / 1000.0)

        /** What "Copy result" puts on the clipboard: one header line, then everything the script printed. */
        fun resultText(): String = buildString {
            append("# TapRun · $hostName ($target) · $status · $seconds\n")
            if (truncated) append("# (output truncated to the last ${MAX_OUTPUT / 1000} k characters)\n")
            append(output)
            if (error != null) {
                if (output.isNotEmpty() && !output.endsWith("\n")) append('\n')
                append("# error: $error\n")
            }
        }
    }

    private const val MAX_OUTPUT = 2_000_000

    private val _current = MutableStateFlow<Run?>(null)
    val current: StateFlow<Run?> = _current

    @Volatile private var client: SSHClient? = null
    @Volatile private var cancelRequested = false
    private var lastScript: String? = null

    /** Normalises clipboard text into a script: LF line endings, no BOM, trailing newline. */
    fun normalise(text: String): String {
        var s = text.removePrefix("\uFEFF").replace("\r\n", "\n").replace('\r', '\n')
        if (!s.endsWith("\n")) s += "\n"
        return s
    }

    fun start(context: Context, host: Host, script: String): Boolean {
        if (_current.value?.running == true) return false
        val identity = Vault.identity() ?: return false
        val app = context.applicationContext
        lastScript = script
        cancelRequested = false
        val started = SystemClock.elapsedRealtime()
        val base = Run(host.id, host.name, host.target)
        _current.value = base
        runCatching { app.startForegroundService(Intent(app, RunService::class.java).putExtra(RunService.EXTRA_HOST, host.name)) }

        thread(name = "taprun-ssh") {
            val out = StringBuilder()
            var truncated = false
            var lastPush = 0L
            fun snapshot() = synchronized(out) { out.toString() }
            var result = base
            try {
                val r = SshExec.run(
                    host.address, host.port, host.user, host.command, script, identity,
                    host.hostKeyType, host.hostKey,
                    onClient = { client = it },
                ) { chunk ->
                    val now = SystemClock.elapsedRealtime()
                    val push = synchronized(out) {
                        out.append(chunk)
                        if (out.length > MAX_OUTPUT) { out.delete(0, out.length - MAX_OUTPUT); truncated = true }
                        (now - lastPush > 150).also { if (it) lastPush = now }
                    }
                    if (push) _current.value = base.copy(output = snapshot(), truncated = truncated, elapsedMs = now - started)
                }
                result = base.copy(exitStatus = r.exitStatus, exitSignal = r.exitSignal)
            } catch (e: HostKeyException) {
                result = base.copy(error = e.message, hostKey = e)
            } catch (e: Exception) {
                result = if (cancelRequested) base.copy(cancelled = true) else base.copy(error = friendly(e, host))
            } finally {
                client = null
                result = result.copy(
                    output = snapshot(), truncated = truncated, running = false,
                    cancelled = result.cancelled || cancelRequested,
                    elapsedMs = SystemClock.elapsedRealtime() - started,
                )
                _current.value = result
                runCatching { app.stopService(Intent(app, RunService::class.java)) }
            }
        }
        return true
    }

    fun cancel() {
        cancelRequested = true
        val c = client ?: return
        thread { runCatching { c.disconnect() } } // network I/O: never on the main thread
    }

    /** Pins the host key from the last attempt and runs the same script again. */
    fun trustAndRerun(context: Context): Boolean {
        val run = _current.value ?: return false
        val hk = run.hostKey ?: return false
        if (hk.expectedFingerprint != null) return false // a changed key is never trusted from here
        Hosts.pinHostKey(run.hostId, hk.type, hk.blob)
        val host = Hosts.get(run.hostId) ?: return false
        val script = lastScript ?: return false
        return start(context, host, script)
    }

    private fun friendly(e: Exception, host: Host): String = when (e) {
        is UserAuthException ->
            "The server refused this device's key. Add its public key (Settings) to ~${host.user}/.ssh/authorized_keys on ${host.address}."
        is ConnectException, is NoRouteToHostException, is SocketTimeoutException, is UnknownHostException ->
            "Can't reach ${host.address}:${host.port} (${e.message ?: e.javaClass.simpleName}). Right network or VPN?"
        else -> e.message ?: e.javaClass.simpleName
    }
}
