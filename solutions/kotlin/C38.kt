/**
 * Challenge 38 — Offline dictionary attack on simplified SRP.
 *
 * Without the k*v term, B no longer depends on the password. An attacker posing as the server picks
 * b, B, u and the salt itself, receives the client's proof, and can then test passwords offline.
 */
object C38 {
    private val N = NIST_P
    private val G = NIST_G

    fun solve(): Solution {
        val rng = Rng(38)
        val words = readLines("data/38.txt")
        val password = words[rng.randint(0, words.size - 1)] // the victim's secret

        // The client talks to what it believes is the server.
        val a = randBelow(rng, N)
        val bigA = G.modPow(a, N)
        // The attacker answers with values of its own choosing.
        val salt = rng.bytes(16)
        val b = randBelow(rng, N)
        val bigB = G.modPow(b, N)
        val u = fromBytes(rng.bytes(16))
        // The client computes its proof from the password.
        val x = Srp.hashInt(salt, password.toByteArray())
        val proof = Srp.proof(bigB.modPow(a + u * x, N), salt)

        // Offline: for each candidate, S = (A * g^(x*u))^b needs only public values and the attacker's b.
        val steps = mutableListOf<Map<String, Any?>>()
        var found = ""
        for (word in words) {
            val guess = Srp.hashInt(salt, word.toByteArray())
            val s = (bigA * G.modPow(guess * u, N)).modPow(b, N)
            val hit = Srp.proof(s, salt).contentEquals(proof)
            steps += mapOf("word" to word, "match" to hit)
            if (hit) {
                found = word
                break
            }
        }

        return Solution(found, mapOf(
            "dictionary_size" to words.size,
            "A" to hexnum(bigA),
            "B" to hexnum(bigB),
            "u" to hexnum(u),
            "salt" to salt.hex(),
            "proof" to proof.hex(),
            "steps" to steps,
            "password" to found,
            "correct" to (found == password),
        ))
    }
}
