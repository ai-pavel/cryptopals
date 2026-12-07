import javax.crypto.Cipher
import javax.crypto.spec.SecretKeySpec

/** Challenge 7 — AES in ECB mode: every block is decrypted independently. */
object C07 {
    const val KEY = "YELLOW SUBMARINE"

    /** Only the AES block transform comes from javax.crypto; the ECB loop is ours. */
    fun ecbDecrypt(key: ByteArray, data: ByteArray): ByteArray {
        val aes = Cipher.getInstance("AES/ECB/NoPadding")
        aes.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"))
        val out = ByteArray(data.size)
        for (i in data.indices step 16) aes.doFinal(data, i, 16, out, i)
        return out
    }

    fun solve(): Solution {
        val ct = readBase64("data/7.txt")
        val padded = ecbDecrypt(KEY.toByteArray(), ct)
        val plaintext = padded.copyOf(padded.size - padded.last().unsigned()).decodeToString() // strip PKCS#7
        return Solution(plaintext.substringBefore('\n'), mapOf(
            "key" to KEY,
            "blocks" to ct.hexBlocks().zip(padded.hexBlocks()) { c, p -> mapOf("ciphertext" to c, "plaintext" to p) },
            "plaintext" to plaintext,
        ))
    }
}
