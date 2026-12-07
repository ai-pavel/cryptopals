import java.math.BigInteger

/**
 * A simulated Diffie–Hellman "echo" protocol, shared by challenges 34 and 35.
 *
 * Nothing goes over a network: the parties are objects and the attacker sits between their calls.
 */
object Dh {
    fun sessionKey(s: BigInteger): ByteArray = sha1(toBytes(s)).copyOf(16)

    /** AES-CBC under the key derived from s, with a fresh IV appended. */
    fun seal(rng: Rng, s: BigInteger, message: ByteArray): ByteArray {
        val iv = rng.bytes(16)
        return cbcEncrypt(sessionKey(s), iv, pkcs7Pad(message)) + iv
    }

    /** Decrypts a packet; throws IllegalArgumentException if the key is wrong (the padding will be invalid). */
    fun openSealed(s: BigInteger, packet: ByteArray): ByteArray {
        val n = packet.size - 16
        return pkcs7Unpad(cbcDecrypt(sessionKey(s), packet.copyOfRange(n, packet.size), packet.copyOf(n)))
    }

    class Party(private val rng: Rng) {
        private lateinit var p: BigInteger
        private lateinit var secret: BigInteger

        /** The shared secret, available after finish(). */
        lateinit var s: BigInteger
            private set

        fun keygen(p: BigInteger, g: BigInteger): BigInteger {
            this.p = p
            secret = randBelow(rng, p)
            return g.modPow(secret, p)
        }

        fun finish(otherPublic: BigInteger) {
            s = otherPublic.modPow(secret, p)
        }
    }
}
