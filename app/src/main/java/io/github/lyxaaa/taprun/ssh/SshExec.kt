package io.github.lyxaaa.taprun.ssh

import io.github.lyxaaa.taprun.vault.SshKey
import net.schmizz.keepalive.KeepAliveProvider
import net.schmizz.sshj.DefaultConfig
import net.schmizz.sshj.SSHClient
import net.schmizz.sshj.common.Buffer
import net.schmizz.sshj.common.KeyType
import net.schmizz.sshj.transport.TransportException
import net.schmizz.sshj.transport.verification.HostKeyVerifier
import net.schmizz.sshj.userauth.keyprovider.KeyProvider
import java.io.InputStream
import java.io.InputStreamReader
import java.security.PublicKey
import java.util.Base64
import kotlin.concurrent.thread

/** The server presented a host key that isn't pinned: either first contact ([expectedFingerprint] null) or a change. */
class HostKeyException(
    val type: String,
    val blob: String,
    val fingerprint: String,
    val expectedFingerprint: String?,
) : Exception(
    if (expectedFingerprint == null) "Unknown host key $fingerprint" else "HOST KEY CHANGED: expected $expectedFingerprint, got $fingerprint",
)

class ExecResult(val exitStatus: Int?, val exitSignal: String?)

/** Pure-JVM SSH exec: connect, authenticate with [identity], pipe [script] into [command], stream output. */
object SshExec {
    fun run(
        address: String,
        port: Int,
        user: String,
        command: String,
        script: String,
        identity: KeyProvider,
        pinnedType: String?,
        pinnedBlob: String?,
        onClient: (SSHClient) -> Unit = {},
        onOutput: (String) -> Unit,
    ): ExecResult {
        val config = DefaultConfig().apply { keepAliveProvider = KeepAliveProvider.KEEP_ALIVE }
        val ssh = SSHClient(config)
        var seenType: String? = null
        var seenBlob: String? = null
        ssh.addHostKeyVerifier(object : HostKeyVerifier {
            override fun verify(hostname: String, port: Int, key: PublicKey): Boolean {
                seenType = KeyType.fromKey(key).toString()
                seenBlob = Base64.getEncoder().encodeToString(Buffer.PlainBuffer().putPublicKey(key).compactData)
                return pinnedBlob != null && pinnedBlob == seenBlob
            }

            // Ask for the pinned key's algorithm first, so the server doesn't offer a different one.
            override fun findExistingAlgorithms(hostname: String, port: Int): List<String> = listOfNotNull(pinnedType)
        })
        ssh.connectTimeout = 10_000
        ssh.connection.keepAlive.keepAliveInterval = 15
        onClient(ssh)
        try {
            try {
                ssh.connect(address, port)
            } catch (e: TransportException) {
                val blob = seenBlob
                if (blob != null && blob != pinnedBlob) {
                    throw HostKeyException(
                        type = seenType ?: "unknown",
                        blob = blob,
                        fingerprint = SshKey.fingerprint(Base64.getDecoder().decode(blob)),
                        expectedFingerprint = pinnedBlob?.let { SshKey.fingerprint(Base64.getDecoder().decode(it)) },
                    )
                }
                throw e
            }
            ssh.authPublickey(user, identity)
            ssh.startSession().use { session ->
                val cmd = session.exec(command)
                val readers = listOf(cmd.inputStream, cmd.errorStream).map { s -> thread(name = "taprun-out") { pump(s, onOutput) } }
                cmd.outputStream.use { it.write(script.toByteArray(Charsets.UTF_8)); it.flush() } // close = EOF
                readers.forEach { it.join() }
                cmd.join()
                return ExecResult(cmd.exitStatus, cmd.exitSignal?.toString())
            }
        } finally {
            runCatching { ssh.disconnect() }
        }
    }

    private fun pump(s: InputStream, onOutput: (String) -> Unit) {
        runCatching {
            InputStreamReader(s, Charsets.UTF_8).use { r ->
                val buf = CharArray(8192)
                while (true) {
                    val n = r.read(buf)
                    if (n < 0) break
                    if (n > 0) onOutput(String(buf, 0, n))
                }
            }
        }
    }
}
