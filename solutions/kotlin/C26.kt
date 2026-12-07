/**
 * Challenge 26 — CTR bitflipping.
 *
 * In CTR, ciphertext = plaintext XOR keystream, so flipping a ciphertext bit flips exactly the same
 * plaintext bit — and, unlike CBC, nothing else is damaged.
 */
object C26 {
    const val PREFIX = "comment1=cooking%20MCs;userdata="
    const val SUFFIX = ";comment2=%20like%20a%20pound%20of%20bacon"
    private val KEY = Rng(26).bytes(16)
    private const val NONCE = 0L

    fun encrypt(userdata: String): ByteArray {
        val quoted = userdata.replace(";", "%3B").replace("=", "%3D")
        return ctr(KEY, NONCE, (PREFIX + quoted + SUFFIX).toByteArray())
    }

    fun decrypt(ct: ByteArray): ByteArray = ctr(KEY, NONCE, ct)

    fun isAdmin(ct: ByteArray): Boolean = ";admin=true;" in decrypt(ct).toString(Charsets.ISO_8859_1)

    fun solve(): Solution {
        val userdata = ":admin<true:" // one bit away from ";admin=true;" and not quoted
        val original = encrypt(userdata)
        val ct = original.copyOf()
        val before = decrypt(original)

        val steps = listOf(0, 6, 11).map { offset ->
            val pos = PREFIX.length + offset // our data sits right after the known prefix
            val old = ct[pos].unsigned()
            ct[pos] = (old xor 1).toByte()
            val now = decrypt(ct)
            mapOf("pos" to pos, "offset" to offset, "ct_before" to old, "ct_after" to ct[pos].unsigned(),
                "pt_before" to before[pos].unsigned(), "pt_after" to now[pos].unsigned(), "plain" to now.hex())
        }

        val admin = isAdmin(ct)
        return Solution("$admin", mapOf(
            "userdata" to userdata,
            "start" to PREFIX.length,
            "cipher" to original.hex(),
            "plain" to before.hex(),
            "admin_before" to isAdmin(original),
            "steps" to steps,
            "cipher_after" to ct.hex(),
            "admin_after" to admin,
        ))
    }
}
