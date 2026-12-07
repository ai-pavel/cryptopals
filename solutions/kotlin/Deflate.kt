import java.io.ByteArrayOutputStream

/**
 * A small DEFLATE compressor (RFC 1951, one block with fixed Huffman codes), written by hand.
 *
 * Every language's standard zlib produces slightly different output, so challenge 51 uses this
 * implementation instead: the compressed length is then the same everywhere.
 * Its output is a valid raw DEFLATE stream that any inflater can read.
 */
object Deflate {
    private val LENGTH_BASE = intArrayOf(
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
        163, 195, 227, 258,
    )
    private val LENGTH_EXTRA = intArrayOf(0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0)
    private val DIST_BASE = intArrayOf(
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049,
        3073, 4097, 6145, 8193, 12289, 16385, 24577,
    )
    private val DIST_EXTRA = intArrayOf(0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13)

    private class BitWriter {
        private val out = ByteArrayOutputStream()
        private var acc = 0
        private var n = 0

        /** Appends `count` bits, least significant first (how DEFLATE packs extra bits). */
        fun bits(value: Int, count: Int) {
            acc = acc or (value shl n)
            n += count
            while (n >= 8) {
                out.write(acc and 0xff)
                acc = acc ushr 8
                n -= 8
            }
        }

        /** Appends a Huffman code, most significant bit first. */
        fun code(value: Int, count: Int) {
            for (i in count - 1 downTo 0) bits((value shr i) and 1, 1)
        }

        fun finish(): ByteArray {
            if (n > 0) out.write(acc and 0xff)
            return out.toByteArray()
        }
    }

    /** A literal/length symbol in the fixed Huffman code. */
    private fun BitWriter.symbol(sym: Int) = when {
        sym < 144 -> code(0x30 + sym, 8)
        sym < 256 -> code(0x190 + sym - 144, 9)
        sym < 280 -> code(sym - 256, 7)
        else -> code(0xC0 + sym - 280, 8)
    }

    private fun find(base: IntArray, value: Int): Int = base.indexOfLast { it <= value }

    /** The three bytes at position i as one number: the key of the match index. */
    private fun ByteArray.prefix(i: Int): Int = this[i].unsigned() shl 16 or (this[i + 1].unsigned() shl 8) or this[i + 2].unsigned()

    fun compress(data: ByteArray): ByteArray {
        val w = BitWriter()
        w.bits(1, 1) // last block
        w.bits(1, 2) // fixed Huffman codes
        val seen = HashMap<Int, MutableList<Int>>() // 3-byte sequence -> positions where it occurred, oldest first
        val n = data.size
        var i = 0
        while (i < n) {
            var bestLen = 0
            var bestDist = 0
            if (i + 3 <= n) {
                for (j in seen[data.prefix(i)].orEmpty().asReversed()) { // nearest candidates first
                    var length = 3
                    while (length < 258 && i + length < n && data[j + length] == data[i + length]) length++
                    if (length > bestLen) { // a tie keeps the nearer match
                        bestLen = length
                        bestDist = i - j
                    }
                }
            }
            val step = if (bestLen > 0) {
                val li = find(LENGTH_BASE, bestLen)
                w.symbol(257 + li)
                w.bits(bestLen - LENGTH_BASE[li], LENGTH_EXTRA[li])
                val di = find(DIST_BASE, bestDist)
                w.code(di, 5)
                w.bits(bestDist - DIST_BASE[di], DIST_EXTRA[di])
                bestLen
            } else {
                w.symbol(data[i].unsigned())
                1
            }
            for (k in i until minOf(i + step, n - 2)) { // index every position we pass
                seen.getOrPut(data.prefix(k)) { mutableListOf() }.add(k)
            }
            i += step
        }
        w.symbol(256) // end of block
        return w.finish()
    }
}
