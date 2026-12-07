defmodule C34 do
  @moduledoc """
  Challenge 34 — MITM key-fixing attack on Diffie-Hellman with parameter injection.

  The attacker replaces both public values with p. Each side then computes p^secret mod p = 0,
  so the "shared secret" is zero and the attacker can derive the same key.
  """

  @message "Ice ice baby, too cold"

  defp msg(from, to, what, note), do: %{from: from, to: to, what: what, note: note}

  def solve do
    rng = Rng.new(34)
    {p, g} = {BigMath.nist_p(), BigMath.nist_g()}

    # A -> M -> B: the attacker swaps A for p.
    {alice, big_a, rng} = Dh.keygen(rng, p, g)
    {bob, big_b, rng} = Dh.keygen(rng, p, g)
    bob = Dh.finish(bob, p)
    # B -> M -> A: the attacker swaps B for p.
    alice = Dh.finish(alice, p)

    # Both sides now hold s = 0; the attacker knows that without knowing a or b.
    {packet_a, rng} = Dh.seal(rng, alice.s, @message)
    seen_a = Dh.open_sealed(0, packet_a)
    {packet_b, _rng} = Dh.seal(rng, bob.s, Dh.open_sealed(bob.s, packet_a))
    seen_b = Dh.open_sealed(0, packet_b)

    log = [
      msg("A", "M", "p, g, A", "real_public"),
      msg("M", "B", "p, g, p", "replaced"),
      msg("B", "M", "B", "real_public"),
      msg("M", "A", "p", "replaced"),
      msg("A", "B", "AES-CBC(msg) + iv", "relayed"),
      msg("B", "A", "AES-CBC(msg) + iv", "relayed")
    ]

    {seen_a,
     %{
       log: log,
       public_differ: big_a != big_b,
       s_alice: alice.s,
       s_bob: bob.s,
       packet_a: Lib.hex(packet_a),
       packet_b: Lib.hex(packet_b),
       attacker_reads_a: seen_a,
       attacker_reads_b: seen_b,
       echo_received: Dh.open_sealed(alice.s, packet_b)
     }}
  end
end
