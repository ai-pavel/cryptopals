import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Map;

/**
 * Challenge 34 — MITM key-fixing attack on Diffie-Hellman with parameter injection.
 *
 * The attacker replaces both public values with p. Each side then computes p^secret mod p = 0,
 * so the "shared secret" is zero and the attacker can derive the same key.
 */
public final class C34 {
    static final String MESSAGE = "Ice ice baby, too cold";

    private static Map<String, Object> hop(String from, String to, String what, String note) {
        return Lib.obj("from", from, "to", to, "what", what, "note", note);
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(34);
        BigInteger p = BigMath.NIST_P, g = BigMath.NIST_G;
        Dh.Party alice = new Dh.Party(rng), bob = new Dh.Party(rng);
        var log = new ArrayList<Map<String, Object>>();

        // A -> M -> B: the attacker swaps A for p.
        var bigA = alice.keygen(p, g);
        log.add(hop("A", "M", "p, g, A", "real_public"));
        log.add(hop("M", "B", "p, g, p", "replaced"));
        var bigB = bob.keygen(p, g);
        bob.finish(p);
        // B -> M -> A: the attacker swaps B for p.
        log.add(hop("B", "M", "B", "real_public"));
        log.add(hop("M", "A", "p", "replaced"));
        alice.finish(p);

        // Both sides now hold s = 0; the attacker knows that without knowing a or b.
        var packetA = Dh.seal(rng, alice.s(), Lib.bytes(MESSAGE));
        log.add(hop("A", "B", "AES-CBC(msg) + iv", "relayed"));
        var seenA = Lib.text(Dh.openSealed(BigInteger.ZERO, packetA));
        var packetB = Dh.seal(rng, bob.s(), Dh.openSealed(bob.s(), packetA));
        log.add(hop("B", "A", "AES-CBC(msg) + iv", "relayed"));
        var seenB = Lib.text(Dh.openSealed(BigInteger.ZERO, packetB));

        return new Lib.Result(seenA, Lib.obj(
            "log", log,
            "public_differ", !bigA.equals(bigB),
            "s_alice", alice.s().intValueExact(),
            "s_bob", bob.s().intValueExact(),
            "packet_a", Lib.hex(packetA),
            "packet_b", Lib.hex(packetB),
            "attacker_reads_a", seenA,
            "attacker_reads_b", seenB,
            "echo_received", Lib.text(Dh.openSealed(alice.s(), packetB))));
    }
}
