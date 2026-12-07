import java.math.BigInteger
import java.math.BigInteger.ONE

/**
 * Challenge 59 — Elliptic Curve Diffie-Hellman and Invalid-Curve Attacks.
 *
 * The point addition formulas never use the curve's b. If Alice does not check that the point she
 * receives is on her curve, we can send points from other curves (same a, different b) that have
 * small-order subgroups, learn her secret modulo each small order, and combine the residues.
 */
object C59 {
    private val MESSAGE = "crazy flamboyant for the rap enjoyment".toByteArray()
    // Curves that differ from ours only in b, with the number of points on each (given in the statement).
    private val WEAK_CURVES = listOf(
        210 to BigInteger("233970423115425145550826547352470124412"),
        504 to BigInteger("233970423115425145544350131142039591210"),
        727 to BigInteger("233970423115425145545378039958152057148"),
    )

    fun mac(point: Ec.Point?, message: ByteArray): ByteArray =
        hmacSha256((if (point == null) "O" else "${point.x},${point.y}").toByteArray(), message)

    /** Alice answers any point with a MAC keyed by secret * point; she never validates the point. */
    class Alice(private val secret: BigInteger) {
        var queries = 0
            private set

        fun respond(point: Ec.Point): ByteArray {
            queries++
            return mac(Ec.mul(secret, point), MESSAGE)
        }
    }

    private fun randomScalar(rng: Rng) = ONE + randBelow(rng, Ec.N - ONE)

    fun solve(): Solution {
        val rng = Rng(59)

        // A normal handshake works: both sides derive the same point.
        val aSecret = randomScalar(rng)
        val bSecret = randomScalar(rng)
        val handshakeOk = Ec.mul(aSecret, Ec.mul(bSecret, Ec.G)) == Ec.mul(bSecret, Ec.mul(aSecret, Ec.G))

        val secret = randomScalar(rng)
        val alice = Alice(secret)

        val residues = mutableListOf<BigInteger>()
        val moduli = mutableListOf<BigInteger>()
        val steps = mutableListOf<Map<String, Any?>>()
        var product = ONE
        for ((b, order) in WEAK_CURVES) {
            val bBig = b.toBigInteger()
            for (r in Subgroup.smallFactors(order)) {
                val rBig = r.toBigInteger()
                if (r == 2 || rBig in moduli || product > Ec.N) continue
                var h: Ec.Point? = null
                while (h == null) h = Ec.mul(order / rBig, Ec.randomPoint(rng, bBig)) // a point of order r on the weak curve
                val tag = alice.respond(h)
                var k: Ec.Point? = null
                var residue = 0
                while (!mac(k, MESSAGE).contentEquals(tag)) { // k runs through 0*h, 1*h, 2*h, ...
                    k = Ec.add(k, h)
                    residue++
                }
                residues += residue.toBigInteger()
                moduli += rBig
                product *= rBig
                steps += mapOf("b" to b, "r" to r, "x" to hexnum(h.x), "on_real_curve" to Ec.onCurve(h),
                    "on_weak_curve" to Ec.onCurve(h, bBig), "residue" to residue)
            }
        }

        val (x, modulus) = Subgroup.crt(residues, moduli)
        return Solution(hexnum(x), mapOf(
            "base_order_is_n" to (Ec.mul(Ec.N, Ec.G) == null),
            "handshake_ok" to handshakeOk,
            "real_b" to Ec.B.intValueExact(),
            "steps" to steps,
            "queries" to alice.queries,
            "modulus_bits" to modulus.bitLength(),
            "n_bits" to Ec.N.bitLength(),
            "secret" to hexnum(x),
            "correct" to (x == secret),
        ))
    }
}
