package io.github.lyxaaa.taprun

import io.github.lyxaaa.taprun.fido.Cbor
import io.github.lyxaaa.taprun.fido.Ctap2
import io.github.lyxaaa.taprun.fido.CtapException
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import javax.crypto.Cipher
import javax.crypto.KeyAgreement
import javax.crypto.Mac
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * A software CTAP2.0 authenticator speaking NFC APDUs, following the spec independently of the
 * client: PIN protocol 1, hmac-secret, short-APDU chaining in, 61xx/GET RESPONSE out.
 */
private class FakeAuthenticator(
    private val pin: String? = null,
    private val maxResponse: Int = 64,
    var protocols: List<Int> = listOf(1),
) {
    private val agreementKey = KeyPairGenerator.getInstance("EC").apply { initialize(ECGenParameterSpec("secp256r1")) }.generateKeyPair()
    private val creds = mutableMapOf<String, ByteArray>() // credId hex -> CredRandom
    private val pinToken = Ctap2.random(32)
    var retries = 8
    private var wrongThisBoot = 0
    private val chained = ByteArrayOutputStream()
    private var pending = ByteArray(0)
    var apdus = 0
    var extendedSeen = 0
    var lastUp: Boolean? = null

    fun transceive(apdu: ByteArray): ByteArray {
        apdus++
        val ins = apdu[1].toInt() and 0xff
        if (ins == 0xA4) return "FIDO_2_0".toByteArray() + OK
        if (ins == 0xC0) return nextChunk()
        val cla = apdu[0].toInt() and 0xff
        if (apdu[4].toInt() == 0 && apdu.size > 7) { // extended length: 00 Lc-hi Lc-lo data Le(2)
            extendedSeen++
            val lc = ((apdu[5].toInt() and 0xff) shl 8) or (apdu[6].toInt() and 0xff)
            assertEquals(7 + lc + 2, apdu.size)
            chained.write(apdu, 7, lc)
        } else {
            val lc = apdu[4].toInt() and 0xff
            chained.write(apdu, 5, lc)
        }
        if (cla == 0x90) return OK
        val req = chained.toByteArray().also { chained.reset() }
        pending = handle(req)
        return nextChunk()
    }

    private fun nextChunk(): ByteArray {
        val n = minOf(maxResponse, pending.size)
        val chunk = pending.copyOf(n)
        pending = pending.copyOfRange(n, pending.size)
        val sw = if (pending.isEmpty()) OK else byteArrayOf(0x61, minOf(pending.size, 255).toByte())
        return chunk + sw
    }

    private fun ok(m: Map<Int, Any>) = byteArrayOf(0) + Cbor.encode(m)
    private fun err(code: Int) = byteArrayOf(code.toByte())
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    /** CTAP 2.1 6.5.6/6.5.7: protocol 1 = SHA-256(Z); protocol 2 = HKDF(Z, "CTAP2 HMAC key") || HKDF(Z, "CTAP2 AES key"). */
    private fun shared(protocol: Int, cose: Map<*, *>): ByteArray {
        require(protocol in protocols) { "client used unsupported protocol $protocol" }
        val z = rawZ(cose)
        if (protocol == 1) return Ctap2.sha256(z)
        fun hkdf(info: String): ByteArray {
            val prk = Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(ByteArray(32), "HmacSHA256")); doFinal(z) }
            return Mac.getInstance("HmacSHA256").run { init(SecretKeySpec(prk, "HmacSHA256")); doFinal(info.toByteArray() + byteArrayOf(1)) }
        }
        return hkdf("CTAP2 HMAC key") + hkdf("CTAP2 AES key")
    }

    private fun enc(protocol: Int, key: ByteArray, data: ByteArray): ByteArray =
        if (protocol == 1) aes(Cipher.ENCRYPT_MODE, key, data)
        else { val iv = Ctap2.random(16); iv + aesIv(Cipher.ENCRYPT_MODE, key.copyOfRange(32, 64), iv, data) }

    private fun dec(protocol: Int, key: ByteArray, data: ByteArray): ByteArray =
        if (protocol == 1) aes(Cipher.DECRYPT_MODE, key, data)
        else aesIv(Cipher.DECRYPT_MODE, key.copyOfRange(32, 64), data.copyOf(16), data.copyOfRange(16, data.size))

    private fun auth(protocol: Int, key: ByteArray, msg: ByteArray): ByteArray =
        if (protocol == 1) Ctap2.hmac(key, msg).copyOf(16) else Ctap2.hmac(key.copyOf(32), msg)

    private fun aesIv(mode: Int, key: ByteArray, iv: ByteArray, data: ByteArray) =
        Cipher.getInstance("AES/CBC/NoPadding").run { init(mode, SecretKeySpec(key, "AES"), IvParameterSpec(iv)); doFinal(data) }

    private fun rawZ(cose: Map<*, *>): ByteArray {
        val pub = agreementKey.public as ECPublicKey
        val peer = KeyFactory.getInstance("EC").generatePublic(
            ECPublicKeySpec(ECPoint(BigInteger(1, cose[-2L] as ByteArray), BigInteger(1, cose[-3L] as ByteArray)), pub.params),
        )
        return KeyAgreement.getInstance("ECDH").run { init(agreementKey.private); doPhase(peer, true); generateSecret() }
    }

    private fun aes(mode: Int, key: ByteArray, data: ByteArray) =
        Cipher.getInstance("AES/CBC/NoPadding").run { init(mode, SecretKeySpec(key, "AES"), IvParameterSpec(ByteArray(16))); doFinal(data) }

    private fun coord(n: BigInteger): ByteArray = n.toByteArray().let { if (it.size > 32) it.copyOfRange(it.size - 32, it.size) else ByteArray(32 - it.size) + it }

    private fun handle(req: ByteArray): ByteArray {
        val p = if (req.size > 1) Cbor.decode(req, 1) as Map<*, *> else emptyMap<Any, Any>()
        return when (req[0].toInt()) {
            0x04 -> ok(mapOf(1 to listOf("FIDO_2_0"), 2 to listOf("hmac-secret"), 3 to ByteArray(16), 4 to mapOf("clientPin" to (pin != null)), 6 to protocols))
            0x06 -> when ((p[2L] as Long).toInt()) {
                1 -> ok(mapOf(3 to retries))
                2 -> {
                    val pub = agreementKey.public as ECPublicKey
                    ok(mapOf(1 to mapOf(1 to 2, 3 to -25, -1 to 1, -2 to coord(pub.w.affineX), -3 to coord(pub.w.affineY))))
                }
                5 -> {
                    val proto = (p[1L] as Long).toInt()
                    val s = shared(proto, p[3L] as Map<*, *>)
                    val hash = dec(proto, s, p[6L] as ByteArray)
                    if (pin == null) err(0x35)
                    else if (retries == 0) err(0x32)
                    else if (wrongThisBoot >= 3) err(0x34)
                    else if (!hash.contentEquals(Ctap2.sha256(pin.toByteArray()).copyOf(16))) {
                        retries--; wrongThisBoot++
                        err(if (retries == 0) 0x32 else if (wrongThisBoot >= 3) 0x34 else CtapException.PIN_INVALID)
                    } else {
                        retries = 8; wrongThisBoot = 0
                        ok(mapOf(2 to enc(proto, s, pinToken)))
                    }
                }
                else -> err(0x01)
            }
            0x01 -> {
                val cdh = p[1L] as ByteArray
                if (pin != null) {
                    val auth = p[8L] as? ByteArray ?: return err(CtapException.PIN_REQUIRED)
                    val proto = (p[9L] as Long).toInt()
                    if (!auth.contentEquals(auth(proto, pinToken, cdh))) return err(0x33)
                }
                assertEquals(true, (p[6L] as Map<*, *>)["hmac-secret"])
                val credId = Ctap2.random(70)
                creds[hex(credId)] = Ctap2.random(32)
                val rpHash = Ctap2.sha256((p[2L] as Map<*, *>)["id"].toString().toByteArray())
                val coseKey = Cbor.encode(mapOf(1 to 2, 3 to -7, -1 to 1, -2 to ByteArray(32), -3 to ByteArray(32)))
                val authData = rpHash + byteArrayOf(0xC1.toByte()) + ByteArray(4) + ByteArray(16) +
                    byteArrayOf(0, credId.size.toByte()) + credId + coseKey + Cbor.encode(mapOf("hmac-secret" to true))
                ok(mapOf(1 to "none", 2 to authData, 3 to emptyMap<String, Any>()))
            }
            0x02 -> {
                lastUp = (p[5L] as? Map<*, *>)?.get("up") as? Boolean ?: true
                val allow = (p[3L] as List<*>).map { (it as Map<*, *>)["id"] as ByteArray }
                val id = allow.firstOrNull { hex(it) in creds } ?: return err(CtapException.NO_CREDENTIALS)
                val ext = (p[4L] as Map<*, *>)["hmac-secret"] as Map<*, *>
                val proto = (ext[4L] as? Long)?.toInt() ?: 1
                val s = shared(proto, ext[1L] as Map<*, *>)
                val saltEnc = ext[2L] as ByteArray
                if (!(ext[3L] as ByteArray).contentEquals(auth(proto, s, saltEnc))) return err(0x2D)
                val salt = dec(proto, s, saltEnc)
                val out = Ctap2.hmac(creds.getValue(hex(id)), salt)
                val rpHash = Ctap2.sha256((p[1L] as String).toByteArray())
                val authData = rpHash + byteArrayOf(0x81.toByte()) + ByteArray(4) + Cbor.encode(mapOf("hmac-secret" to enc(proto, s, out)))
                val m = mutableMapOf<Int, Any>(2 to authData, 3 to ByteArray(70))
                if (allow.size > 1) m[1] = mapOf("id" to id, "type" to "public-key")
                ok(m)
            }
            else -> err(0x01)
        }
    }

    companion object { val OK = byteArrayOf(0x90.toByte(), 0x00) }
}

class Ctap2Test {
    private val rp = "taprun:vault"

    @Test
    fun hmacSecretIsStablePerCredentialAndSalt() {
        val auth = FakeAuthenticator()
        val ctap = Ctap2(auth::transceive)
        ctap.select()
        assertTrue("hmac-secret" in ctap.getInfo().extensions)
        val cred = ctap.makeCredential(rp, null)
        assertEquals(70, cred.size)
        val salt = Ctap2.random(32)
        val a = ctap.hmacSecret(rp, listOf(cred), salt)
        val b = ctap.hmacSecret(rp, listOf(cred), salt)
        assertNull(a.credentialId) // single-entry allowList: key may omit it
        assertArrayEquals(a.output, b.output)
        assertFalse(a.output.contentEquals(ctap.hmacSecret(rp, listOf(cred), Ctap2.random(32)).output))
    }

    @Test
    fun longAllowListUsesChainingAndIdentifiesCredential() {
        val auth = FakeAuthenticator()
        val ctap = Ctap2(auth::transceive)
        val c1 = ctap.makeCredential(rp, null)
        val c2 = ctap.makeCredential(rp, null)
        val strangers = List(4) { Ctap2.random(70) } // ~500 bytes of allowList: forces chained APDUs
        val salt = Ctap2.random(32)
        val before = auth.apdus
        val r = ctap.hmacSecret(rp, strangers + c2 + c1, salt)
        assertTrue("expected chained APDUs", auth.apdus - before > 3)
        assertArrayEquals(c2, r.credentialId)
        assertArrayEquals(ctap.hmacSecret(rp, listOf(c2), salt).output, r.output)
    }

    @Test
    fun unknownCredentialIsReported() {
        val ctap = Ctap2(FakeAuthenticator()::transceive)
        try {
            ctap.hmacSecret(rp, listOf(Ctap2.random(70)), Ctap2.random(32))
            fail()
        } catch (e: CtapException) {
            assertEquals(CtapException.NO_CREDENTIALS, e.code)
        }
    }

    @Test
    fun pinProtectedKey() {
        val ctap = Ctap2(FakeAuthenticator(pin = "123456")::transceive)
        assertEquals(true, ctap.getInfo().options["clientPin"])
        try { ctap.makeCredential(rp, null); fail() } catch (e: CtapException) { assertEquals(CtapException.PIN_REQUIRED, e.code) }
        try { ctap.makeCredential(rp, "000000"); fail() } catch (e: CtapException) { assertEquals(CtapException.PIN_INVALID, e.code) }
        val key = FakeAuthenticator(pin = "123456")
        val c2 = Ctap2(key::transceive)
        assertEquals(8, c2.pinRetries())
        try { c2.makeCredential(rp, "000000"); fail() } catch (e: CtapException) { assertEquals(CtapException.PIN_INVALID, e.code) }
        assertEquals(7, c2.pinRetries())
        c2.makeCredential(rp, "123456")
        assertEquals(8, c2.pinRetries()) // a correct PIN resets the count
        repeat(2) { try { c2.makeCredential(rp, "0000"); fail() } catch (_: CtapException) {} }
        try { c2.makeCredential(rp, "0000"); fail() } catch (e: CtapException) {
            assertEquals(0x34, e.code); assertTrue(CtapException.isPinError(e.code))
        }
        val cred = ctap.makeCredential(rp, "123456")
        // Unlocking never needs the PIN.
        assertEquals(32, ctap.hmacSecret(rp, listOf(cred), Ctap2.random(32)).output.size)
    }

    @Test
    fun hkdfMatchesRfc5869() {
        // RFC 5869 test case 3 (empty salt = 32 zero bytes, empty info): first 32 bytes of OKM.
        val okm = Ctap2.hkdf(ByteArray(22) { 0x0b }, "")
        assertEquals("8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d", okm.joinToString("") { "%02x".format(it) })
    }

    @Test
    fun pinProtocol2() {
        val key = FakeAuthenticator(pin = "abc123XY", protocols = listOf(1))
        val cred = Ctap2(key::transceive).makeCredential(rp, "abc123XY")
        val salt = Ctap2.random(32)
        val v1 = Ctap2(key::transceive).hmacSecret(rp, listOf(cred), salt).output

        key.protocols = listOf(2) // a CTAP 2.1 key that only speaks protocol 2
        val c2 = Ctap2(key::transceive)
        try { c2.makeCredential(rp, "abc123xy"); fail() } catch (e: CtapException) { assertEquals(CtapException.PIN_INVALID, e.code) }
        assertEquals(7, c2.pinRetries())
        c2.makeCredential(rp, "abc123XY")
        // Same credential, same salt: the hmac-secret (so the SSH key) doesn't depend on the protocol.
        assertArrayEquals(v1, Ctap2(key::transceive).hmacSecret(rp, listOf(cred), salt).output)
        assertTrue(c2.trace.any { it.startsWith("clientPin(p2") })
    }

    @Test
    fun longMessagesUseExtendedApdusWhenSupported() {
        val key = FakeAuthenticator(protocols = listOf(2, 1))
        val salt = Ctap2.random(32)
        val cred = Ctap2(key::transceive).makeCredential(rp, null)
        val ids = listOf(cred, Ctap2.random(120), Ctap2.random(120)) // > 255 bytes: chained or extended
        val short = Ctap2(key::transceive).hmacSecret(rp, ids, salt).output
        assertEquals(0, key.extendedSeen)
        val ext = Ctap2(key::transceive, maxExtendedApdu = 1024)
        assertArrayEquals(short, ext.hmacSecret(rp, ids, salt).output)
        assertEquals(1, key.extendedSeen)
        assertTrue(ext.trace.any { it.startsWith("getAssertion") && it.contains("extended") })
    }

    @Test
    fun hmacSecretWithoutUserPresence() {
        val key = FakeAuthenticator(protocols = listOf(2, 1))
        val ctap = Ctap2(key::transceive)
        val cred = ctap.makeCredential(rp, null)
        val salt = Ctap2.random(32)
        val a = ctap.hmacSecret(rp, listOf(cred), salt, up = false).output
        assertEquals(false, key.lastUp)
        assertTrue(ctap.trace.any { it.startsWith("getAssertion(up=false)") })
        val b = ctap.hmacSecret(rp, listOf(cred), salt).output
        assertEquals(true, key.lastUp)
        assertArrayEquals(a, b) // the SSH key doesn't depend on up
    }
}
