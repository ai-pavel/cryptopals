import java.math.BigInteger

/**
 * Secure Remote Password (SRP), shared by challenges 36 and 37.
 *
 * Integers are hashed as their decimal ASCII text, and a hash becomes an integer by reading its
 * digest as a big-endian number.
 */
object Srp {
    val N = NIST_P
    val G = NIST_G
    val K = THREE

    fun hashInt(vararg parts: ByteArray): BigInteger =
        fromBytes(sha256(parts.fold(ByteArray(0)) { acc, part -> acc + part }))

    fun dec(n: BigInteger): ByteArray = n.toString().toByteArray()

    /** The proof both sides derive from S: HMAC-SHA256(SHA256(S), salt). */
    fun proof(s: BigInteger, salt: ByteArray): ByteArray = hmacSha256(sha256(dec(s)), salt)

    /** Stores a salt and a verifier v = g^x, never the password. */
    class Server(private val rng: Rng, password: ByteArray) {
        private val salt = rng.bytes(16)
        val v: BigInteger = G.modPow(hashInt(salt, password), N)
        private lateinit var bigA: BigInteger
        private lateinit var b: BigInteger
        private lateinit var bigB: BigInteger

        /** The secret S the server computed in the last check(). */
        lateinit var s: BigInteger
            private set

        /** Receives A, answers with the salt and B = k*v + g^b. */
        fun hello(bigA: BigInteger): Pair<ByteArray, BigInteger> {
            this.bigA = bigA
            b = randBelow(rng, N)
            bigB = (K * v + G.modPow(b, N)).mod(N)
            return salt to bigB
        }

        fun check(proof: ByteArray): Boolean {
            val u = hashInt(dec(bigA), dec(bigB))
            s = (bigA * v.modPow(u, N)).modPow(b, N)
            return proof(s, salt).contentEquals(proof)
        }
    }

    /** The honest client's side: returns the HMAC it sends and the secret S it computed. */
    fun clientProof(
        salt: ByteArray, password: ByteArray, a: BigInteger, bigA: BigInteger, bigB: BigInteger,
    ): Pair<ByteArray, BigInteger> {
        val u = hashInt(dec(bigA), dec(bigB))
        val x = hashInt(salt, password)
        val base = (bigB - K * G.modPow(x, N)).mod(N) // mod keeps the base non-negative
        val s = base.modPow(a + u * x, N)
        return proof(s, salt) to s
    }
}
