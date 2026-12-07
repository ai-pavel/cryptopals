import java.math.BigInteger

/**
 * Challenge 34 — MITM key-fixing attack on Diffie-Hellman with parameter injection.
 *
 * The attacker replaces both public values with p. Each side then computes p^secret mod p = 0,
 * so the "shared secret" is zero and the attacker can derive the same key.
 */
object C34 {
    const val MESSAGE = "Ice ice baby, too cold"

    private fun hop(from: String, to: String, what: String, note: String) =
        mapOf("from" to from, "to" to to, "what" to what, "note" to note)

    fun solve(): Solution {
        val rng = Rng(34)
        val (p, g) = NIST_P to NIST_G
        val alice = Dh.Party(rng)
        val bob = Dh.Party(rng)
        val log = mutableListOf<Map<String, Any?>>()

        // A -> M -> B: the attacker swaps A for p.
        val bigA = alice.keygen(p, g)
        log += hop("A", "M", "p, g, A", "real_public")
        log += hop("M", "B", "p, g, p", "replaced")
        val bigB = bob.keygen(p, g)
        bob.finish(p)
        // B -> M -> A: the attacker swaps B for p.
        log += hop("B", "M", "B", "real_public")
        log += hop("M", "A", "p", "replaced")
        alice.finish(p)

        // Both sides now hold s = 0; the attacker knows that without knowing a or b.
        val packetA = Dh.seal(rng, alice.s, MESSAGE.toByteArray())
        log += hop("A", "B", "AES-CBC(msg) + iv", "relayed")
        val seenA = Dh.openSealed(BigInteger.ZERO, packetA).decodeToString()
        val packetB = Dh.seal(rng, bob.s, Dh.openSealed(bob.s, packetA))
        log += hop("B", "A", "AES-CBC(msg) + iv", "relayed")
        val seenB = Dh.openSealed(BigInteger.ZERO, packetB).decodeToString()

        return Solution(seenA, mapOf(
            "log" to log,
            "public_differ" to (bigA != bigB),
            "s_alice" to alice.s.intValueExact(),
            "s_bob" to bob.s.intValueExact(),
            "packet_a" to packetA.hex(),
            "packet_b" to packetB.hex(),
            "attacker_reads_a" to seenA,
            "attacker_reads_b" to seenB,
            "echo_received" to Dh.openSealed(alice.s, packetB).decodeToString(),
        ))
    }
}
