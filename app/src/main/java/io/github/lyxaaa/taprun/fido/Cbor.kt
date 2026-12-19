package io.github.lyxaaa.taprun.fido

import java.io.ByteArrayOutputStream

/**
 * Minimal CBOR (RFC 8949) — just what CTAP2 needs: integers, byte/text strings, arrays,
 * maps, booleans and null. Maps are written in CTAP2 canonical order (shorter encoded key
 * first, then bytewise). Decoded integers are [Long]; decoded maps keep their keys as Long/String.
 */
object Cbor {
    fun encode(value: Any?): ByteArray = ByteArrayOutputStream().also { write(it, value) }.toByteArray()

    fun decode(bytes: ByteArray, offset: Int = 0): Any? = Reader(bytes, offset).read()

    private fun head(out: ByteArrayOutputStream, major: Int, n: Long) {
        val mt = major shl 5
        when {
            n < 24 -> out.write(mt or n.toInt())
            n < 0x100 -> { out.write(mt or 24); out.write(n.toInt()) }
            n < 0x10000 -> { out.write(mt or 25); be(out, n, 2) }
            n < 0x100000000L -> { out.write(mt or 26); be(out, n, 4) }
            else -> { out.write(mt or 27); be(out, n, 8) }
        }
    }

    private fun be(out: ByteArrayOutputStream, n: Long, bytes: Int) {
        for (i in bytes - 1 downTo 0) out.write(((n shr (8 * i)) and 0xff).toInt())
    }

    private fun write(out: ByteArrayOutputStream, v: Any?) {
        when (v) {
            null -> out.write(0xf6)
            is Boolean -> out.write(if (v) 0xf5 else 0xf4)
            is Int -> write(out, v.toLong())
            is Long -> if (v >= 0) head(out, 0, v) else head(out, 1, -1 - v)
            is ByteArray -> { head(out, 2, v.size.toLong()); out.write(v) }
            is String -> {
                val b = v.toByteArray(Charsets.UTF_8)
                head(out, 3, b.size.toLong()); out.write(b)
            }
            is List<*> -> { head(out, 4, v.size.toLong()); v.forEach { write(out, it) } }
            is Map<*, *> -> {
                head(out, 5, v.size.toLong())
                v.entries.map { encode(it.key) to encode(it.value) }
                    .sortedWith { a, b -> canonical(a.first, b.first) }
                    .forEach { out.write(it.first); out.write(it.second) }
            }
            else -> throw IllegalArgumentException("CBOR: unsupported type ${v::class.java.name}")
        }
    }

    private fun canonical(a: ByteArray, b: ByteArray): Int {
        if (a.size != b.size) return a.size - b.size
        for (i in a.indices) {
            val d = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (d != 0) return d
        }
        return 0
    }

    private class Reader(private val b: ByteArray, private var pos: Int) {
        fun read(): Any? {
            if (pos >= b.size) throw IllegalArgumentException("CBOR: truncated")
            val ib = b[pos++].toInt() and 0xff
            val major = ib shr 5
            val info = ib and 0x1f
            if (major == 7) {
                return when (info) {
                    20 -> false
                    21 -> true
                    22, 23 -> null
                    25 -> { pos += 2; null } // half float: not used by CTAP
                    26 -> { pos += 4; null }
                    27 -> { pos += 8; null }
                    else -> throw IllegalArgumentException("CBOR: unsupported simple value $info")
                }
            }
            val n = arg(info)
            return when (major) {
                0 -> n
                1 -> -1 - n
                2 -> bytes(n.toInt())
                3 -> String(bytes(n.toInt()), Charsets.UTF_8)
                4 -> List(n.toInt()) { read() }
                5 -> LinkedHashMap<Any?, Any?>().apply {
                    repeat(n.toInt()) { val k = read(); put(k, read()) }
                }
                6 -> read() // semantic tag: ignore the tag, keep the value
                else -> throw IllegalArgumentException("CBOR: bad major type $major")
            }
        }

        private fun arg(info: Int): Long = when {
            info < 24 -> info.toLong()
            info == 24 -> uint(1)
            info == 25 -> uint(2)
            info == 26 -> uint(4)
            info == 27 -> uint(8)
            else -> throw IllegalArgumentException("CBOR: indefinite lengths are not supported")
        }

        private fun uint(n: Int): Long {
            if (pos + n > b.size) throw IllegalArgumentException("CBOR: truncated")
            var r = 0L
            repeat(n) { r = (r shl 8) or (b[pos++].toLong() and 0xff) }
            return r
        }

        private fun bytes(n: Int): ByteArray {
            if (n < 0 || pos + n > b.size) throw IllegalArgumentException("CBOR: truncated")
            return b.copyOfRange(pos, pos + n).also { pos += n }
        }
    }
}
