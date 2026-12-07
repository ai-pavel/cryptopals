import java.math.BigInteger

/**
 * Challenge 37 — Break SRP with a zero key.
 *
 * The server computes S = (A * v^u)^b mod N. If the client sends A = 0 (or any multiple of N),
 * S is 0 no matter what the password is, so the client can compute the proof without knowing it.
 */
object C37 {
    private val PASSWORD = "correct horse battery staple".toByteArray()

    fun solve(): Solution {
        val server = Srp.Server(Rng(37), PASSWORD)
        val keys = mapOf("0" to BigInteger.ZERO, "N" to Srp.N, "2N" to (Srp.N shl 1))
        val cases = keys.map { (name, bigA) ->
            val (salt, _) = server.hello(bigA)
            val proof = Srp.proof(BigInteger.ZERO, salt) // we know S will be 0
            val ok = server.check(proof)
            mapOf("A" to name, "server_s" to hexnum(server.s), "proof" to proof.hex(), "ok" to ok)
        }
        val accepted = cases.count { it["ok"] == true }
        return Solution("$accepted/${cases.size}", mapOf("cases" to cases))
    }
}
