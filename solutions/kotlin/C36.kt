/**
 * Challenge 36 — Implement Secure Remote Password (SRP).
 *
 * The server proves nothing about the password it does not already store, and an eavesdropper sees
 * only values that do not allow an offline guess. Both sides must arrive at the same secret S.
 */
object C36 {
    const val EMAIL = "alice@example.com"
    private val PASSWORD = "correct horse battery staple".toByteArray()

    fun login(rng: Rng, server: Srp.Server, password: ByteArray): Map<String, Any?> {
        val a = randBelow(rng, Srp.N)
        val bigA = Srp.G.modPow(a, Srp.N)
        val (salt, bigB) = server.hello(bigA)
        val (hmac, s) = Srp.clientProof(salt, password, a, bigA, bigB)
        val ok = server.check(hmac)
        return mapOf("A" to hexnum(bigA), "B" to hexnum(bigB), "salt" to salt.hex(), "proof" to hmac.hex(),
            "client_s" to hexnum(s), "server_s" to hexnum(server.s), "ok" to ok)
    }

    fun solve(): Solution {
        val rng = Rng(36)
        val server = Srp.Server(rng, PASSWORD)
        val good = login(rng, server, PASSWORD)
        val bad = login(rng, server, "wrong password".toByteArray())
        val pass = good["ok"] == true && bad["ok"] == false
        return Solution(if (pass) "OK" else "FAIL", mapOf(
            "email" to EMAIL,
            "verifier" to hexnum(server.v),
            "good" to good,
            "bad" to bad,
        ))
    }
}
