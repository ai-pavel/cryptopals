import java.math.BigInteger
import java.math.BigInteger.ONE
import java.math.BigInteger.TWO
import java.math.BigInteger.ZERO

/**
 * Elliptic curves in short Weierstrass form y^2 = x^3 + a*x + b over GF(p), for challenges 59 and 61.
 *
 * A point is a pair (x, y); the point at infinity (the group identity) is null.
 */
object Ec {
    val P = BigInteger("233970423115425145524320034830162017933")
    val A: BigInteger = (-95051).toBigInteger()
    val B: BigInteger = 11279326.toBigInteger()
    val G = Point(182.toBigInteger(), BigInteger("85518893674295321206118380980485522083"))
    /** The prime order of G. */
    val N = BigInteger("29246302889428143187362802287225875743")
    /** Points on the whole curve: 8 * N. */
    val ORDER = BigInteger("233970423115425145498902418297807005944")

    data class Point(val x: BigInteger, val y: BigInteger)

    /** Point addition. Note that the curve's b never appears: the formulas work on any curve with this a. */
    fun add(p1: Point?, p2: Point?): Point? {
        if (p1 == null) return p2
        if (p2 == null) return p1
        val (x1, y1) = p1
        val (x2, y2) = p2
        if (x1 == x2 && (y1 + y2).mod(P).signum() == 0) return null
        val m = if (p1 == p2) ((THREE * x1 * x1 + A) * invmod((TWO * y1).mod(P), P)).mod(P)
        else ((y2 - y1) * invmod((x2 - x1).mod(P), P)).mod(P)
        val x3 = (m * m - x1 - x2).mod(P)
        return Point(x3, (m * (x1 - x3) - y1).mod(P))
    }

    /** Scalar multiplication by double-and-add. */
    fun mul(k: BigInteger, point: Point?): Point? {
        var result: Point? = null
        var addend = point
        for (i in 0 until k.bitLength()) {
            if (k.testBit(i)) result = add(result, addend)
            addend = add(addend, addend)
        }
        return result
    }

    /** True if the point lies on the curve with the given b (and our a and p). */
    fun onCurve(point: Point?, b: BigInteger = B): Boolean {
        val (x, y) = point ?: return true
        return (y * y - x.pow(3) - A * x - b).mod(P).signum() == 0
    }

    /** A square root of n modulo the prime p by Tonelli–Shanks, or null if n is not a square. */
    fun sqrtMod(value: BigInteger, p: BigInteger): BigInteger? {
        val n = value.mod(p)
        if (n.signum() == 0) return ZERO
        val last = p - ONE
        val half = last shr 1
        if (n.modPow(half, p) != ONE) return null
        val s = last.lowestSetBit // p - 1 = q * 2^s with q odd
        val q = last shr s
        var z = TWO
        while (z.modPow(half, p) != last) z += ONE // the smallest non-residue
        var m = s
        var c = z.modPow(q, p)
        var t = n.modPow(q, p)
        var r = n.modPow((q + ONE) shr 1, p)
        while (t != ONE) {
            var i = 0
            var t2 = t
            while (t2 != ONE) {
                t2 = (t2 * t2).mod(p)
                i++
            }
            val b = c.modPow(ONE shl (m - i - 1), p)
            m = i
            c = (b * b).mod(p)
            t = (t * c).mod(p)
            r = (r * b).mod(p)
        }
        return r
    }

    /** A pseudo-random point on y^2 = x^3 + a*x + b: pick x until the right-hand side is a non-zero square. */
    fun randomPoint(rng: Rng, b: BigInteger): Point {
        while (true) {
            val x = randBelow(rng, P)
            val y = sqrtMod(x.pow(3) + A * x + b, P)
            if (y != null && y.signum() != 0) return Point(x, y)
        }
    }
}
