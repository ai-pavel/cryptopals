/**
 * Challenge 13 — ECB cut-and-paste.
 *
 * ECB blocks are independent, so ciphertext blocks from different messages can be recombined.
 * We build a block that decrypts to "admin" + padding and paste it after "...&role=".
 */
object C13 {
    private val KEY = Rng(13).bytes(16)

    fun parseKv(text: String): Map<String, String> =
        text.split("&").associate { it.substringBefore('=') to it.substringAfter('=') }

    fun profileFor(email: String): String =
        "email=${email.replace("&", "").replace("=", "")}&uid=10&role=user" // eat the metacharacters

    fun oracle(email: String): ByteArray = ecbEncrypt(KEY, pkcs7Pad(profileFor(email).toByteArray()))

    /** One oracle call. `plain` is what happens inside the oracle; the attacker only sees `cipher`. */
    class Step(val title: String, val email: String, val take: List<Int>) {
        val cipher = oracle(email).hexBlocks()

        fun toMap() = mapOf(
            "title" to title,
            "email_hex" to email.toByteArray().hex(),
            "plain" to pkcs7Pad(profileFor(email).toByteArray()).hexBlocks(),
            "cipher" to cipher,
            "take" to take,
        )
    }

    fun solve(): Solution {
        // "email=" is 6 bytes and "&uid=10&role=" is 13, so a 13-byte email ends block 1 right after "role=".
        val emailA = "foo12@bar.com"
        // 10 filler bytes complete block 0; block 1 is then exactly "admin" plus valid padding.
        val emailB = "A".repeat(10) + pkcs7Pad("admin".toByteArray()).decodeToString()

        val a = Step("prefix", emailA, listOf(0, 1))
        val b = Step("admin", emailB, listOf(1))
        val forged = (a.cipher[0] + a.cipher[1] + b.cipher[1]).unhex()

        val decrypted = pkcs7Unpad(ecbDecrypt(KEY, forged)).decodeToString()
        val profile = parseKv(decrypted)
        return Solution(profile.getValue("role"), mapOf(
            "steps" to listOf(a.toMap(), b.toMap()),
            "forged" to forged.hexBlocks(),
            "decrypted" to decrypted,
            "profile" to profile,
        ))
    }
}
