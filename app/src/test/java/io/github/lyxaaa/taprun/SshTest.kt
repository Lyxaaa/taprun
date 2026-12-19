package io.github.lyxaaa.taprun

import io.github.lyxaaa.taprun.fido.Ctap2
import io.github.lyxaaa.taprun.ssh.HostKeyException
import io.github.lyxaaa.taprun.ssh.SshExec
import io.github.lyxaaa.taprun.vault.SshKey
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Test
import java.io.File

class SshTest {
    // A fixed test-only seed, so an sshd fixture can authorise its public key.
    private val seed = SshKey.seedFromHmacSecret(Ctap2.sha256("taprun-test".toByteArray()))
    private val pub = SshKey.publicKey(seed)

    @Test
    fun publicKeyFormat() {
        val line = SshKey.authorizedKey(pub, "taprun-test")
        assertTrue(line.startsWith("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI"))
        assertTrue(SshKey.fingerprint(SshKey.blob(pub)).matches(Regex("SHA256:[A-Za-z0-9+/]{43}")))
        // Written out so it can be checked with `ssh-keygen -lf` and used by the sshd fixture.
        File("build/test-pubkey.txt").apply { parentFile.mkdirs() }.writeText(line + "\n")
        File("build/test-fingerprint.txt").writeText(SshKey.fingerprint(SshKey.blob(pub)) + "\n")
    }

    /** Needs a live sshd: TAPRUN_TEST_SSH=host:port with build/test-pubkey.txt authorised for root. */
    @Test
    fun endToEndAgainstSshd() {
        val target = System.getenv("TAPRUN_TEST_SSH")
        assumeTrue(target != null)
        val (host, port) = target!!.split(":").let { it[0] to it[1].toInt() }
        val script = "echo hello from \$(whoami)\necho oops >&2\nprintf 'caf\\303\\251\\n'\nexit 3\n"
        fun run(type: String?, blob: String?, cmd: String = "sh -s") = StringBuilder().let { out ->
            SshExec.run(host, port, "root", cmd, script, SshKey.identity(seed, pub), type, blob) { synchronized(out) { out.append(it) } } to out.toString()
        }

        val first = try { run(null, null); null } catch (e: HostKeyException) { e }
        requireNotNull(first) { "unpinned host must raise HostKeyException" }
        assertEquals(null, first.expectedFingerprint)

        val (res, out) = run(first.type, first.blob)
        assertEquals(3, res.exitStatus)
        assertTrue(out, out.contains("hello from root"))
        assertTrue(out, out.contains("oops"))
        assertTrue(out, out.contains("café"))

        // The default remote command (bash, else sh) must work too.
        val (res2, out2) = run(first.type, first.blob, io.github.lyxaaa.taprun.ssh.Hosts.DEFAULT_COMMAND)
        assertEquals(3, res2.exitStatus)
        assertTrue(out2, out2.contains("hello from root"))

        // A different pinned key must be refused as a change.
        val wrong = SshKey.blob(SshKey.publicKey(Ctap2.random(32))).let { java.util.Base64.getEncoder().encodeToString(it) }
        val changed = try { run("ssh-ed25519", wrong); null } catch (e: HostKeyException) { e }
        requireNotNull(changed)
        assertTrue(changed.expectedFingerprint != null)
    }
}
