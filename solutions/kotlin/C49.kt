/**
 * Challenge 49 — CBC-MAC Message Forgery.
 *
 * CBC-MAC is the last block of a CBC encryption. Two classic mistakes:
 * 1. letting the sender choose the IV — it gives full control over the first message block;
 * 2. MACing variable-length messages — a MAC is a valid "IV" for continuing with another message.
 */
object C49 {
    private val KEY = Rng(49).bytes(16)

    fun cbcMac(message: ByteArray, iv: ByteArray): ByteArray = cbcEncrypt(KEY, iv, pkcs7Pad(message)).takeLast(16).toByteArray()

    /** Protocol 2 server: from=X&tx_list=to:amount;to:amount. Malformed entries are skipped. */
    fun parseTransfers(message: ByteArray): List<Map<String, Any?>> {
        val text = message.toString(Charsets.ISO_8859_1)
        val sender = text.substringBefore('&').removePrefix("from=")
        return text.substringAfter("tx_list=").split(';').mapNotNull { entry ->
            val to = entry.substringBefore(':')
            val amount = entry.substringAfter(':', "")
            val valid = to.isNotEmpty() && to.all { it.isLetterOrDigit() } && amount.isNotEmpty() && amount.all { it in '0'..'9' }
            if (valid) mapOf("from" to sender, "to" to to, "amount" to amount.toInt()) else null
        }
    }

    fun solve(): Solution {
        val rng = Rng(4949)

        // --- Protocol 1: message || IV || MAC, the client picks the IV.
        // The attacker can get this signed, because it only moves the attacker's own money.
        val mine = "from=mally&to=mally&amount=1000000"
        val iv = rng.bytes(16)
        val mac = cbcMac(mine.toByteArray(), iv)
        // Change the first block and compensate in the IV: block0 XOR IV stays the same.
        val forged = "from=alice&to=mally&amount=1000000"
        val forgedIv = iv xor (mine.toByteArray() xor forged.toByteArray())
        val accepted1 = cbcMac(forged.toByteArray(), forgedIv).contentEquals(mac)
        val part1 = mapOf(
            "signed" to mine, "iv" to iv.hex(), "mac" to mac.hex(),
            "forged" to forged, "forged_iv" to forgedIv.hex(),
            "accepted" to accepted1,
        )

        // --- Protocol 2: message || MAC, fixed zero IV, a list of transfers.
        val zero = ByteArray(16)
        val captured = "from=alice&tx_list=bob:10;carol:25"
        val capturedMac = cbcMac(captured.toByteArray(), zero)
        // A second message the attacker can get signed for its own account.
        val extra = "from=mally&tx_list=mally:1;mally:1000000".toByteArray()
        val extraMac = cbcMac(extra, zero)
        // Continue the victim's CBC chain: its MAC plays the role of the IV for our message.
        val forged2 = pkcs7Pad(captured.toByteArray()) + (extra xor capturedMac) + extra.copyOfRange(16, extra.size)
        val transfers = parseTransfers(forged2)
        val part2 = mapOf(
            "captured" to captured, "captured_mac" to capturedMac.hex(),
            "extra" to extra.decodeToString(), "extra_mac" to extraMac.hex(),
            "forged_blocks" to forged2.hexBlocks(),
            "forged_mac" to extraMac.hex(),
            "accepted" to cbcMac(forged2, zero).contentEquals(extraMac),
            "transfers" to transfers,
        )

        val stolen = (if (accepted1) 1000000 else 0) +
            transfers.filter { it["from"] == "alice" && it["to"] == "mally" }.sumOf { it["amount"] as Int }
        return Solution(stolen.toString(), mapOf("controlled_iv" to part1, "length_extension" to part2, "stolen" to stolen))
    }
}
