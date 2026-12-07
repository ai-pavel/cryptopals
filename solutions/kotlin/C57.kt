import java.math.BigInteger

/**
 * Challenge 57 — Diffie-Hellman Revisited: Small Subgroup Confinement.
 *
 * The group modulo p has small subgroups besides the intended one of order q. If Bob accepts a
 * "public key" of small order r, his answer depends only on his secret modulo r, which we can find
 * by trying all r values. Enough such residues determine the whole secret (Chinese Remainder Theorem).
 */
object C57 {
    val P = BigInteger(
        "7199773997391911030609999317773941274322764333428698921736339643928346453700085358802973900485592" +
            "910475480089726140708102474957429903531369589969318716771",
    )
    val G = BigInteger(
        "4565356397095740655436854503483826832136106141639563487732438195343690437606117828318042418238184" +
            "896212352329118608100083187535033402010599512641674644143",
    )
    val Q = BigInteger("236234353446506858198510045061214171961")

    fun solve(): Solution {
        val rng = Rng(57)
        val bob = Subgroup.Bob(rng, P, G, Q)
        val factors = Subgroup.smallFactors((P - BigInteger.ONE) / Q)
        val found = Subgroup.confine(rng, bob, P, factors, enough = Q)
        return Solution(hexnum(found.x), mapOf(
            "q_bits" to Q.bitLength(),
            "factors" to factors,
            "steps" to found.steps,
            "modulus_bits" to found.m.bitLength(),
            "queries" to bob.queries,
            "mac_checks" to found.steps.sumOf { it["tries"] as Int },
            "secret" to hexnum(found.x),
            "correct" to (found.x == bob.secret),
        ))
    }
}
