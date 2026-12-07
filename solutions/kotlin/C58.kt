import java.math.BigInteger
import java.math.BigInteger.ONE
import java.math.BigInteger.ZERO

/**
 * Challenge 58 — Pollard's Method for Catching Kangaroos.
 *
 * When a discrete logarithm is known to lie in an interval, it can be found in about the square
 * root of the interval's size. Combined with the residues from small-subgroup confinement, this
 * recovers a secret even when the small subgroups reveal only part of it.
 */
object C58 {
    val P = BigInteger(
        "11470374874925275658116663507232161402086650258453896274534991676898999262641581519101074740642369" +
            "848233294239851519212341844337347119899874391456329785623",
    )
    val Q = BigInteger("335062023296420808191071248367701059461")
    val G = BigInteger(
        "62295233533396129697815926608474108588988135873845993997829017993606363556674025855516778300905856" +
            "7397963466103140082647486611657350811560630587013183357",
    )
    val Y_20 = BigInteger(
        "77600738480326895053950057056773658766546291892980527757545976074466175586003940767648142360819916" +
            "43094239886772481052254010323780165093955236429914607119",
    )
    val Y_40 = BigInteger(
        "93888974780133995506941146144987906910341874530893552596026140741329188438998332773974481442458832" +
            "25611726912025846772975325932794909655215329941809013733",
    )

    fun solve(): Solution {
        // The two sample targets from the statement.
        val samples = listOf(20 to Y_20, 40 to Y_40).map { (bits, y) ->
            val run = Subgroup.kangaroo(P, G, y, ZERO, ONE shl bits)
            mapOf("index" to run.index.longValueExact(), "k" to run.k, "tame_steps" to run.tameSteps,
                "wild_steps" to run.wildSteps, "range_bits" to bits, "correct" to (G.modPow(run.index, P) == y))
        }

        // Bob again: the small subgroups give only x mod r this time.
        val rng = Rng(58)
        val bob = Subgroup.Bob(rng, P, G, Q)
        val known = Subgroup.confine(rng, bob, P, Subgroup.smallFactors((P - ONE) / Q), enough = Q)
        val (n, r) = known.x to known.m
        // x = n + m*r with 0 <= m <= (q-1)/r, so y * g^-n = (g^r)^m: a logarithm in a short interval.
        val yShifted = (bob.publicKey * G.modPow(Q - n, P)).mod(P)
        val bound = (Q - ONE) / r
        val run = Subgroup.kangaroo(P, G.modPow(r, P), yShifted, ZERO, bound)
        val x = n + run.index * r

        return Solution(hexnum(x), mapOf(
            "samples" to samples,
            "steps" to known.steps,
            "known_bits" to r.bitLength(),
            "q_bits" to Q.bitLength(),
            "residue" to hexnum(n),
            "range_bits" to bound.bitLength(),
            "kangaroo" to mapOf("k" to run.k, "tame_steps" to run.tameSteps, "wild_steps" to run.wildSteps,
                "m" to hexnum(run.index)),
            "secret" to hexnum(x),
            "correct" to (x == bob.secret),
        ))
    }
}
