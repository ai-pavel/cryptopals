// Big-number helpers for the public-key challenges: Diffie–Hellman, SRP, RSA.
//
// BigInteger's `%` is a remainder that keeps the sign of the dividend; Python's `%` is never
// negative, so these files always use `mod` instead.

import java.math.BigInteger
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

/** The 1536-bit MODP group from RFC 3526, as given in challenge 33. */
val NIST_P = BigInteger(
    "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd" +
        "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed" +
        "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f" +
        "83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff",
    16,
)
val NIST_G: BigInteger = BigInteger.TWO
val THREE: BigInteger = BigInteger.valueOf(3)
private val SMALL_PRIMES = listOf(2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37).map { it.toBigInteger() }

/** An RSA key with e = 3. */
class RsaKey(val p: BigInteger, val q: BigInteger, val n: BigInteger, val e: BigInteger, val d: BigInteger)

/** Minimal big-endian bytes; zero is the empty string. */
fun toBytes(n: BigInteger): ByteArray {
    val raw = n.toByteArray() // two's complement: may carry a leading zero sign byte
    return if (raw[0] == 0.toByte()) raw.copyOfRange(1, raw.size) else raw
}

/** Big-endian bytes left-padded with zeros to `size` bytes: a fixed-width RSA block. */
fun toBytes(n: BigInteger, size: Int): ByteArray {
    val raw = toBytes(n)
    return if (raw.size >= size) raw else ByteArray(size - raw.size) + raw
}

fun fromBytes(data: ByteArray) = BigInteger(1, data)

/** Numbers travel through the trace as lowercase hex strings without a prefix. */
fun hexnum(n: BigInteger): String = n.toString(16)

/** A reproducible "random" number in [0, n): enough bytes from the generator, reduced mod n. */
fun randBelow(rng: Rng, n: BigInteger): BigInteger = fromBytes(rng.bytes((n.bitLength() + 7) / 8)).mod(n)

fun sha256(data: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(data)

fun hmacSha256(key: ByteArray, message: ByteArray): ByteArray =
    Mac.getInstance("HmacSHA256").run {
        init(SecretKeySpec(key, "HmacSHA256"))
        doFinal(message)
    }

/** Extended Euclid: returns (g, x, y) with a*x + b*y = g = gcd(a, b). */
fun egcd(x: BigInteger, y: BigInteger): Triple<BigInteger, BigInteger, BigInteger> {
    var (a, b) = x to y
    var (x0, y0, x1, y1) = listOf(BigInteger.ONE, BigInteger.ZERO, BigInteger.ZERO, BigInteger.ONE)
    while (b.signum() != 0) {
        val q = a / b // both stay non-negative here, so truncation equals Python's floor
        a = b.also { b = a - q * b }
        x0 = x1.also { x1 = x0 - q * x1 }
        y0 = y1.also { y1 = y0 - q * y1 }
    }
    return Triple(a, x0, y0)
}

/** The multiplicative inverse of a modulo m; throws if it does not exist. */
fun invmod(a: BigInteger, m: BigInteger): BigInteger {
    val (g, x, _) = egcd(a.mod(m), m)
    if (g != BigInteger.ONE) throw ArithmeticException("no inverse")
    return x.mod(m)
}

/** Miller–Rabin with twelve fixed bases, so every language agrees on the answer. */
fun isPrime(n: BigInteger): Boolean {
    if (n < BigInteger.TWO) return false
    SMALL_PRIMES.firstOrNull { n.mod(it).signum() == 0 }?.let { return n == it }
    val last = n - BigInteger.ONE
    val r = last.lowestSetBit // n - 1 = d * 2^r with d odd
    val d = last shr r
    // A base is a witness of compositeness unless its power sequence reaches 1 or n - 1 in time.
    return SMALL_PRIMES.none { a ->
        var x = a.modPow(d, n)
        if (x == BigInteger.ONE || x == last) return@none false
        repeat(r - 1) {
            x = (x * x).mod(n)
            if (x == last) return@none false
        }
        true
    }
}

/** A prime of exactly `bits` bits with p = 2 (mod 3), so that e = 3 is invertible mod p - 1. */
fun genPrime(rng: Rng, bits: Int): BigInteger {
    var n = fromBytes(rng.bytes(bits / 8)).setBit(bits - 1).setBit(0)
    while (n.mod(THREE).toInt() != 2 || !isPrime(n)) n += BigInteger.TWO
    return n
}

/** RSA key with e = 3 from two `bits`-bit primes. */
fun rsaKeygen(rng: Rng, bits: Int = 256): RsaKey {
    val p = genPrime(rng, bits)
    val q = genPrime(rng, bits)
    val et = (p - BigInteger.ONE) * (q - BigInteger.ONE)
    return RsaKey(p, q, p * q, THREE, invmod(THREE, et))
}

/** Integer cube root (floor) by binary search. */
fun icbrt(n: BigInteger): BigInteger {
    var lo = BigInteger.ZERO
    var hi = BigInteger.ONE shl ((n.bitLength() + 2) / 3 + 1)
    while (lo < hi) {
        val mid = (lo + hi + BigInteger.ONE) shr 1
        if (mid.pow(3) <= n) lo = mid else hi = mid - BigInteger.ONE
    }
    return lo
}

/** c^d mod n computed through the two prime factors (CRT), about four times faster. */
fun rsaDecrypt(key: RsaKey, c: BigInteger): BigInteger {
    val (p, q) = key.p to key.q
    val mp = c.mod(p).modPow(key.d.mod(p - BigInteger.ONE), p)
    val mq = c.mod(q).modPow(key.d.mod(q - BigInteger.ONE), q)
    return (mq + q * ((mp - mq) * invmod(q, p)).mod(p)).mod(key.n)
}

/** Division rounded towards minus infinity, like Python's `//`; BigInteger's `/` rounds towards zero. */
fun floorDiv(a: BigInteger, b: BigInteger): BigInteger {
    val (q, r) = a.divideAndRemainder(b)
    return if (r.signum() != 0 && r.signum() != b.signum()) q - BigInteger.ONE else q
}

/** Division rounded towards plus infinity. */
fun ceilDiv(a: BigInteger, b: BigInteger): BigInteger = -floorDiv(-a, b)
