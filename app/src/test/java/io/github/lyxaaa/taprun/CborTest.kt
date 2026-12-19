package io.github.lyxaaa.taprun

import io.github.lyxaaa.taprun.fido.Cbor
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test

class CborTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test
    fun rfc8949Vectors() {
        assertEquals("00", hex(Cbor.encode(0)))
        assertEquals("17", hex(Cbor.encode(23)))
        assertEquals("1818", hex(Cbor.encode(24)))
        assertEquals("1903e8", hex(Cbor.encode(1000)))
        assertEquals("1a000f4240", hex(Cbor.encode(1000000)))
        assertEquals("20", hex(Cbor.encode(-1)))
        assertEquals("3863", hex(Cbor.encode(-100)))
        assertEquals("6449455446", hex(Cbor.encode("IETF")))
        assertEquals("4401020304", hex(Cbor.encode(byteArrayOf(1, 2, 3, 4))))
        assertEquals("83010203", hex(Cbor.encode(listOf(1, 2, 3))))
        assertEquals("f5", hex(Cbor.encode(true)))
    }

    @Test
    fun ctapCanonicalMapOrder() {
        // CTAP2 canonical: shorter encoded keys first, then bytewise. COSE key order is 1, 3, -1, -2, -3.
        val cose = mapOf(-3 to 0, -1 to 0, 3 to 0, -2 to 0, 1 to 0)
        assertEquals("a5" + "0100" + "0300" + "2000" + "2100" + "2200", hex(Cbor.encode(cose)))
        val m = mapOf("type" to 1, "id" to 2, "alg" to 3)
        val decoded = Cbor.decode(Cbor.encode(m)) as Map<*, *>
        assertEquals(listOf("id", "alg", "type"), decoded.keys.toList())
    }

    @Test
    fun roundTrip() {
        val v = mapOf(1 to byteArrayOf(9, 8, 7), 2 to listOf("a", -5, true), 3 to mapOf("x" to 300))
        val d = Cbor.decode(Cbor.encode(v)) as Map<*, *>
        assertArrayEquals(byteArrayOf(9, 8, 7), d[1L] as ByteArray)
        assertEquals(listOf("a", -5L, true), d[2L])
        assertEquals(mapOf("x" to 300L), d[3L])
    }
}
