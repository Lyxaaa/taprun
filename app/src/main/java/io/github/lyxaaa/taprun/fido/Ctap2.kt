package io.github.lyxaaa.taprun.fido

import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.MessageDigest
import java.security.SecureRandom
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

class CtapException(val code: Int, message: String) : Exception(message) {
    companion object {
        const val NO_CREDENTIALS = 0x2E
        const val PIN_INVALID = 0x31
        const val PIN_REQUIRED = 0x36

        /** Errors about the PIN itself: retrying with the same input can only burn more PIN tries. */
        fun isPinError(code: Int) = code in 0x31..0x38
    }
}

/**
 * The few CTAP2 operations TapRun needs, spoken to a FIDO2 security key over NFC (ISO 7816-4
 * APDUs): authenticatorGetInfo, PIN/UV auth protocol 1 (key agreement + getPinToken),
 * authenticatorMakeCredential and authenticatorGetAssertion with the `hmac-secret` extension.
 *
 * [transceive] sends one APDU and returns the response including the status word, e.g.
 * `IsoDep::transceive`. Everything here blocks, so call it off the main thread.
 */
class Ctap2(
    private val transceive: (ByteArray) -> ByteArray,
    /** Largest APDU the reader takes if it supports extended-length APDUs (IsoDep), else 0: short APDUs only. */
    private val maxExtendedApdu: Int = 0,
) {

    class Info(
        val versions: List<String>,
        val extensions: List<String>,
        val options: Map<String, Boolean>,
        val pinProtocols: List<Int> = emptyList(),
    )

    /** What the key answered, step by step, for "Copy details". Never holds a PIN, token or key material. */
    val trace = mutableListOf<String>()

    /** Result of an hmac-secret assertion. [credentialId] is null if the key omitted it (allowed for a one-entry allowList). */
    class HmacResult(val credentialId: ByteArray?, val output: ByteArray)

    /** [shared]: protocol 1 = SHA-256(Z) (32 bytes); protocol 2 = HMAC key || AES key (64 bytes). */
    private class Agreement(val protocol: Int, val platformKey: Map<Int, Any>, val shared: ByteArray)

    /** PIN/UV auth protocol: 2 when the key offers it (CTAP 2.1, what browsers use), else 1. */
    private val protocol: Int by lazy { if (2 in getInfo().pinProtocols) 2 else 1 }

    fun select() {
        val r = transceive(SELECT_FIDO)
        if (sw(r) != 0x9000) throw CtapException(-1, "That NFC device isn't a FIDO2 security key.")
    }

    fun getInfo(): Info {
        val m = command(CMD_GET_INFO, null)
        val info = Info(
            versions = (m[1L] as? List<*>)?.filterIsInstance<String>() ?: emptyList(),
            extensions = (m[2L] as? List<*>)?.filterIsInstance<String>() ?: emptyList(),
            options = (m[4L] as? Map<*, *>)?.entries
                ?.filter { it.key is String && it.value is Boolean }
                ?.associate { it.key as String to it.value as Boolean } ?: emptyMap(),
            pinProtocols = (m[6L] as? List<*>)?.filterIsInstance<Long>()?.map { it.toInt() } ?: emptyList(),
        )
        trace += "info: versions=${info.versions} ext=${info.extensions} options=${info.options} " +
            "pinProtocols=${info.pinProtocols} fw=${m[14L]} aaguid=${(m[3L] as? ByteArray)?.let { hex(it) }}"
        return info
    }

    /**
     * Creates a non-discoverable ES256 credential with hmac-secret enabled and returns its ID.
     * [pin] is needed when the key has a PIN and requires it for registration.
     */
    fun makeCredential(rpId: String, pin: String?): ByteArray {
        val clientDataHash = random(32)
        val params = mutableMapOf<Int, Any>(
            1 to clientDataHash,
            2 to mapOf("id" to rpId, "name" to "TapRun"),
            3 to mapOf("id" to random(16), "name" to "taprun", "displayName" to "TapRun"),
            4 to listOf(mapOf("alg" to -7, "type" to "public-key")),
            6 to mapOf("hmac-secret" to true),
        )
        if (pin != null) {
            val a = keyAgreement()
            val token = pinToken(a, pin)
            params[8] = authenticate(a.protocol, token, clientDataHash)
            params[9] = a.protocol
        }
        val m = command(CMD_MAKE_CREDENTIAL, params)
        val authData = m[2L] as? ByteArray ?: throw CtapException(-1, "Security key returned no authenticator data.")
        // rpIdHash(32) flags(1) signCount(4) aaguid(16) credIdLen(2) credId ...
        if (authData.size < 55 || authData[32].toInt() and FLAG_AT == 0) {
            throw CtapException(-1, "Security key returned no credential.")
        }
        val len = ((authData[53].toInt() and 0xff) shl 8) or (authData[54].toInt() and 0xff)
        if (authData.size < 55 + len) throw CtapException(-1, "Malformed credential data.")
        return authData.copyOfRange(55, 55 + len)
    }

    /**
     * Asks the key for HMAC-SHA-256(CredRandom, [salt]) for whichever of [credentialIds] it holds.
     * No PIN/UV is used, so the output is stable for a given credential and salt.
     */
    fun hmacSecret(rpId: String, credentialIds: List<ByteArray>, salt: ByteArray, up: Boolean = true): HmacResult {
        require(salt.size == 32)
        try {
            return hmacAssertion(keyAgreement(protocol), rpId, credentialIds, salt, up)
        } catch (e: CtapException) {
            if (e.code == CtapException.NO_CREDENTIALS || e.code < 0) throw e
            probe(rpId, credentialIds, salt)
            throw e
        }
    }

    /** After a failed hmac-secret assertion: safe checks (no PIN) so "Copy details" shows which part the key rejects. */
    private fun probe(rpId: String, credentialIds: List<ByteArray>, salt: ByteArray) {
        trace += "probe: PIN retries"
        runCatching { trace += "  retries=${pinRetries()}" }
        trace += "probe: plain assertion (no extension)"
        runCatching {
            command(CMD_GET_ASSERTION, mapOf(1 to rpId, 2 to random(32), 3 to credentialIds.map { mapOf("id" to it, "type" to "public-key") }))
        }
        val other = if (protocol == 2) 1 else 2
        trace += "probe: plain assertion, up=false"
        runCatching {
            command(
                CMD_GET_ASSERTION,
                mapOf(1 to rpId, 2 to random(32), 3 to credentialIds.map { mapOf("id" to it, "type" to "public-key") }, 5 to mapOf("up" to false)),
            )
        }
        trace += "probe: hmac-secret, up=false"
        runCatching { hmacAssertion(keyAgreement(protocol), rpId, credentialIds, salt, up = false) }
        trace += "probe: hmac-secret with PIN protocol $other"
        runCatching { hmacAssertion(keyAgreement(other), rpId, credentialIds, salt) }
        trace += "probe: hmac-secret, protocol $protocol, other APDU framing"
        useExtended = !useExtended
        runCatching { hmacAssertion(keyAgreement(protocol), rpId, credentialIds, salt) }
        useExtended = !useExtended
    }

    private fun hmacAssertion(a: Agreement, rpId: String, credentialIds: List<ByteArray>, salt: ByteArray, up: Boolean = true): HmacResult {
        val saltEnc = encrypt(a, salt)
        val saltAuth = authenticate(a.protocol, a.shared, saltEnc)
        val input = mutableMapOf<Int, Any>(1 to a.platformKey, 2 to saltEnc, 3 to saltAuth)
        if (a.protocol != 1) input[4] = a.protocol
        val params = mutableMapOf<Int, Any>(
            1 to rpId,
            2 to random(32),
            3 to credentialIds.map { mapOf("id" to it, "type" to "public-key") },
            4 to mapOf("hmac-secret" to input),
        )
        // up=false: no fresh user presence. Used right after makeCredential in the same tap, which some
        // keys (YubiKey fw 5.8 over NFC) won't approve twice.
        if (!up) params[5] = mapOf("up" to false)
        val m = command(CMD_GET_ASSERTION, params)
        val credentialId = (m[1L] as? Map<*, *>)?.get("id") as? ByteArray
        val authData = m[2L] as? ByteArray ?: throw CtapException(-1, "Security key returned no authenticator data.")
        if (authData.size <= 37 || authData[32].toInt() and FLAG_ED == 0) {
            throw CtapException(-1, "Security key returned no hmac-secret.")
        }
        val ext = Cbor.decode(authData, 37) as? Map<*, *>
        val enc = ext?.get("hmac-secret") as? ByteArray ?: throw CtapException(-1, "Security key returned no hmac-secret.")
        val out = decrypt(a, enc)
        if (out.size != 32) throw CtapException(-1, "Unexpected hmac-secret length.")
        return HmacResult(credentialId, out)
    }

    /** PIN tries left before the key blocks its PIN (authenticatorClientPIN getPINRetries). Doesn't use one. */
    fun pinRetries(): Int {
        val m = command(CMD_CLIENT_PIN, mapOf(1 to protocol, 2 to PIN_GET_RETRIES))
        return (m[3L] as? Long)?.toInt() ?: throw CtapException(-1, "Security key didn't report its PIN retries.")
    }

    // --- PIN/UV auth protocols 1 and 2 (CTAP 2.1 section 6.5.6 / 6.5.7) ---------------------

    private fun keyAgreement(protocol: Int = this.protocol): Agreement {
        val m = command(CMD_CLIENT_PIN, mapOf(1 to protocol, 2 to PIN_GET_KEY_AGREEMENT))
        val cose = m[1L] as? Map<*, *> ?: throw CtapException(-1, "No key agreement key from security key.")
        val x = cose[-2L] as? ByteArray ?: throw CtapException(-1, "Bad key agreement key.")
        val y = cose[-3L] as? ByteArray ?: throw CtapException(-1, "Bad key agreement key.")

        val kpg = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }
        val kp = kpg.generateKeyPair()
        val pub = kp.public as ECPublicKey
        val peer = KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), pub.params),
        )
        val z = KeyAgreement.getInstance("ECDH").run {
            init(kp.private); doPhase(peer, true); generateSecret()
        }
        val platformKey = mapOf(
            1 to 2, // kty: EC2
            3 to -25, // alg: ECDH-ES+HKDF-256 (as CTAP2 requires)
            -1 to 1, // crv: P-256
            -2 to fixed32(pub.w.affineX),
            -3 to fixed32(pub.w.affineY),
        )
        val zx = fixed32(BigInteger(1, z))
        val shared = if (protocol == 1) sha256(zx) else hkdf(zx, "CTAP2 HMAC key") + hkdf(zx, "CTAP2 AES key")
        zx.fill(0)
        return Agreement(protocol, platformKey, shared)
    }

    private fun encrypt(a: Agreement, data: ByteArray): ByteArray =
        if (a.protocol == 1) {
            aes(Cipher.ENCRYPT_MODE, a.shared, data, ByteArray(16))
        } else {
            val iv = random(16)
            iv + aes(Cipher.ENCRYPT_MODE, a.shared.copyOfRange(32, 64), data, iv)
        }

    private fun decrypt(a: Agreement, data: ByteArray): ByteArray =
        if (a.protocol == 1) {
            aes(Cipher.DECRYPT_MODE, a.shared, data, ByteArray(16))
        } else {
            if (data.size < 32) throw CtapException(-1, "Encrypted reply too short.")
            aes(Cipher.DECRYPT_MODE, a.shared.copyOfRange(32, 64), data.copyOfRange(16, data.size), data.copyOf(16))
        }

    private fun pinToken(a: Agreement, pin: String): ByteArray {
        val pinHash = sha256(pin.toByteArray(Charsets.UTF_8)).copyOf(16)
        val m = command(
            CMD_CLIENT_PIN,
            mapOf(1 to a.protocol, 2 to PIN_GET_TOKEN, 3 to a.platformKey, 6 to encrypt(a, pinHash)),
        )
        val enc = m[2L] as? ByteArray ?: throw CtapException(-1, "Security key returned no PIN token.")
        return decrypt(a, enc)
    }

    // --- Transport ---------------------------------------------------------------------------

    private fun command(cmd: Int, params: Map<Int, Any?>?): Map<*, *> {
        val data = byteArrayOf(cmd.toByte()) + (params?.let { Cbor.encode(it) } ?: ByteArray(0))
        val framing = if (useExtended && data.size > 255 && data.size + 9 <= maxExtendedApdu) "extended" else "short"
        val resp = if (framing == "extended") sendExtended(data) else sendMsg(data)
        if (resp.isEmpty()) throw CtapException(-1, "Empty response from security key.")
        val status = resp[0].toInt() and 0xff
        val name = when (cmd) {
            CMD_MAKE_CREDENTIAL -> "makeCredential"
            CMD_GET_ASSERTION -> "getAssertion" + if ((params?.get(5) as? Map<*, *>)?.get("up") == false) "(up=false)" else ""
            CMD_GET_INFO -> "getInfo"
            CMD_CLIENT_PIN -> "clientPin(p${params?.get(1)}, sub ${params?.get(2)})"
            else -> "cmd $cmd"
        }
        trace += "$name [${data.size} B, $framing] -> " + if (status == 0) "ok" else "0x%02X".format(status)
        if (status != 0) throw CtapException(status, describe(status))
        if (resp.size == 1) return emptyMap<Any, Any>()
        return Cbor.decode(resp, 1) as? Map<*, *> ?: throw CtapException(-1, "Malformed response from security key.")
    }

    /** Messages over 255 bytes go as one extended-length APDU when the reader supports it, instead of chaining. */
    private var useExtended = true

    /** NFCCTAP_MSG as one extended-length APDU (Lc 3 bytes, Le 2 bytes). */
    private fun sendExtended(data: ByteArray): ByteArray {
        val apdu = byteArrayOf(0x80.toByte(), 0x10, 0x00, 0x00, 0x00, (data.size shr 8).toByte(), data.size.toByte()) +
            data + byteArrayOf(0x00, 0x00)
        return collect(transceive(apdu))
    }

    /** NFCCTAP_MSG with ISO 7816-4 short-APDU command chaining and GET RESPONSE for long replies. */
    private fun sendMsg(data: ByteArray): ByteArray {
        var off = 0
        var r: ByteArray
        while (true) {
            val len = minOf(255, data.size - off)
            val last = off + len >= data.size
            val apdu = ByteArray(5 + len + if (last) 1 else 0) // trailing Le=0x00 on the last block
            apdu[0] = if (last) 0x80.toByte() else 0x90.toByte()
            apdu[1] = 0x10
            apdu[4] = len.toByte()
            System.arraycopy(data, off, apdu, 5, len)
            r = transceive(apdu)
            off += len
            if (last) break
            if (sw(r) != 0x9000) throw CtapException(-1, "Security key rejected a chained command (SW %04X).".format(sw(r)))
        }
        return collect(r)
    }

    /** Reads the reply, following 61xx with GET RESPONSE. */
    private fun collect(first: ByteArray): ByteArray {
        var r = first
        val out = ByteArrayOutputStream()
        while (true) {
            val s = sw(r)
            if (r.size >= 2) out.write(r, 0, r.size - 2)
            r = when {
                s == 0x9000 -> return out.toByteArray()
                s shr 8 == 0x61 -> transceive(byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, (s and 0xff).toByte()))
                else -> throw CtapException(-1, "Security key error (SW %04X).".format(s))
            }
        }
    }

    private fun sw(r: ByteArray): Int =
        if (r.size < 2) -1 else ((r[r.size - 2].toInt() and 0xff) shl 8) or (r[r.size - 1].toInt() and 0xff)

    companion object {
        private const val CMD_MAKE_CREDENTIAL = 0x01
        private const val CMD_GET_ASSERTION = 0x02
        private const val CMD_GET_INFO = 0x04
        private const val CMD_CLIENT_PIN = 0x06
        private const val PIN_GET_RETRIES = 0x01
        private const val PIN_GET_KEY_AGREEMENT = 0x02
        private const val PIN_GET_TOKEN = 0x05
        private const val FLAG_AT = 0x40
        private const val FLAG_ED = 0x80

        private val SELECT_FIDO = byteArrayOf(
            0x00, 0xA4.toByte(), 0x04, 0x00, 0x08,
            0xA0.toByte(), 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01, 0x00,
        )

        private val rng = SecureRandom()

        fun random(n: Int) = ByteArray(n).also { rng.nextBytes(it) }

        fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

        fun hmac(key: ByteArray, data: ByteArray): ByteArray =
            Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(key, "HmacSHA256")); doFinal(data) }

        private fun aes(mode: Int, key: ByteArray, data: ByteArray, iv: ByteArray): ByteArray =
            Cipher.getInstance("AES/CBC/NoPadding").run {
                init(mode, SecretKeySpec(key, "AES"), IvParameterSpec(iv))
                doFinal(data)
            }

        /** Protocol 1: first 16 bytes of HMAC(key, msg). Protocol 2: full HMAC with the first 32 bytes of key. */
        private fun authenticate(protocol: Int, key: ByteArray, msg: ByteArray): ByteArray =
            if (protocol == 1) hmac(key, msg).copyOf(16) else hmac(key.copyOf(32), msg)

        /** HKDF-SHA-256 with a 32-byte zero salt and 32 bytes of output, as PIN protocol 2 uses it. */
        fun hkdf(ikm: ByteArray, info: String): ByteArray {
            val prk = hmac(ByteArray(32), ikm)
            return hmac(prk, info.toByteArray(Charsets.US_ASCII) + byteArrayOf(1))
        }

        private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

        private fun fixed32(n: BigInteger): ByteArray {
            val b = n.toByteArray()
            return when {
                b.size == 32 -> b
                b.size > 32 -> b.copyOfRange(b.size - 32, b.size)
                else -> ByteArray(32 - b.size) + b
            }
        }

        fun describe(code: Int): String = when (code) {
            0x01 -> "The security key didn't understand the command."
            0x14 -> "Request too large for this security key."
            0x26 -> "The security key doesn't support a required option."
            0x27 -> "The security key refused the operation."
            0x28 -> "The security key's storage is full."
            CtapException.NO_CREDENTIALS -> "This security key isn't enrolled in TapRun."
            0x2F -> "Timed out waiting for the security key."
            CtapException.PIN_INVALID -> "Wrong PIN."
            0x32 -> "The security key's PIN is blocked (too many wrong tries)."
            0x34 -> "Too many wrong PINs — remove the key and try again."
            0x35 -> "This security key has no PIN set; leave the PIN empty."
            CtapException.PIN_REQUIRED -> "This security key needs its PIN for setup. Enter it and tap again."
            0x37 -> "That PIN doesn't meet the key's policy."
            0x38 -> "The PIN has expired on this key."
            else -> "Security key error 0x%02X.".format(code)
        }
    }
}
