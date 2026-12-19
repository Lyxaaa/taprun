package io.github.lyxaaa.taprun.vault

import io.github.lyxaaa.taprun.fido.Ctap2
import net.schmizz.sshj.common.Ed25519KeyFactory
import net.schmizz.sshj.userauth.keyprovider.KeyPairWrapper
import net.schmizz.sshj.userauth.keyprovider.KeyProvider
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import java.io.ByteArrayOutputStream
import java.util.Base64

/** Ed25519 SSH keys built from a 32-byte seed. Nothing here touches storage. */
object SshKey {
    private const val TYPE = "ssh-ed25519"

    /** The seed is an HMAC output from the security key, run through a domain-separating HMAC. */
    fun seedFromHmacSecret(output: ByteArray): ByteArray =
        Ctap2.hmac(output, "taprun ssh-ed25519 v1".toByteArray())

    fun publicKey(seed: ByteArray): ByteArray =
        Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded

    /** SSH wire-format public key blob: string "ssh-ed25519", string key. */
    fun blob(pub: ByteArray): ByteArray = ByteArrayOutputStream().apply {
        sshString(TYPE.toByteArray()); sshString(pub)
    }.toByteArray()

    /** One `authorized_keys` line. */
    fun authorizedKey(pub: ByteArray, comment: String): String =
        "$TYPE ${Base64.getEncoder().encodeToString(blob(pub))} $comment"

    /** Same format as `ssh-keygen -l`: SHA256:<unpadded base64>. */
    fun fingerprint(blob: ByteArray): String =
        "SHA256:" + Base64.getEncoder().withoutPadding().encodeToString(Ctap2.sha256(blob))

    /** An sshj identity for one connection. The JCA key objects live only as long as the run. */
    fun identity(seed: ByteArray, pub: ByteArray): KeyProvider =
        KeyPairWrapper(Ed25519KeyFactory.getPublicKey(pub), Ed25519KeyFactory.getPrivateKey(seed))

    private fun ByteArrayOutputStream.sshString(b: ByteArray) {
        write(b.size ushr 24); write(b.size ushr 16 and 0xff); write(b.size ushr 8 and 0xff); write(b.size and 0xff)
        write(b)
    }
}
