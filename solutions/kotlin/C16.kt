/**
 * Challenge 16 — CBC bitflipping attacks.
 *
 * In CBC, plaintext block i = AES^-1(ciphertext block i) XOR ciphertext block i-1.
 * Flipping a bit in ciphertext block i-1 flips the same bit in plaintext block i
 * (and scrambles plaintext block i-1, which we do not care about).
 */
object C16 {
    const val PREFIX = "comment1=cooking%20MCs;userdata="
    const val SUFFIX = ";comment2=%20like%20a%20pound%20of%20bacon"
    private val rng = Rng(16)
    private val KEY = rng.bytes(16)
    private val IV = rng.bytes(16)

    fun encrypt(userdata: String): ByteArray {
        val quoted = userdata.replace(";", "%3B").replace("=", "%3D")
        return cbcEncrypt(KEY, IV, pkcs7Pad((PREFIX + quoted + SUFFIX).toByteArray()))
    }

    fun decrypt(ct: ByteArray): ByteArray = pkcs7Unpad(cbcDecrypt(KEY, IV, ct))

    // Latin-1 maps every byte to one char, so the scrambled block cannot break the search.
    fun isAdmin(ct: ByteArray): Boolean = ";admin=true;" in decrypt(ct).toString(Charsets.ISO_8859_1)

    fun solve(): Solution {
        // ':' and '<' differ from ';' and '=' in exactly one bit, and they are not quoted.
        val userdata = ":admin<true:"
        val original = encrypt(userdata)
        val ct = original.copyOf()
        val before = decrypt(original)

        // The user data starts exactly at block 2, so we edit the same offsets in ciphertext block 1.
        val targetBlock = PREFIX.length / BLOCK
        val steps = listOf(0, 6, 11).map { offset ->
            val pos = (targetBlock - 1) * BLOCK + offset
            val old = ct[pos].unsigned()
            ct[pos] = (old xor 1).toByte()
            val now = decrypt(ct)
            mapOf(
                "block" to targetBlock - 1,
                "offset" to offset,
                "ct_before" to old,
                "ct_after" to ct[pos].unsigned(),
                "pt_before" to before[targetBlock * BLOCK + offset].unsigned(),
                "pt_after" to now[targetBlock * BLOCK + offset].unsigned(),
                "cipher" to ct.hexBlocks(),
                "plain" to now.hexBlocks(),
            )
        }

        val admin = isAdmin(ct)
        return Solution("$admin", mapOf(
            "userdata" to userdata,
            "target_block" to targetBlock,
            "cipher" to original.hexBlocks(),
            "plain" to before.hexBlocks(),
            "admin_before" to isAdmin(original),
            "steps" to steps,
            "admin_after" to admin,
        ))
    }
}
