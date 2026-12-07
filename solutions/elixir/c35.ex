defmodule C35 do
  @moduledoc """
  Challenge 35 — DH with negotiated groups, broken with malicious "g" parameters.

  If the attacker controls g, the shared secret collapses to a value the attacker can name:
  g = 1 gives s = 1, g = p gives s = 0, g = p - 1 gives s = 1 or p - 1.
  """
  import BigMath, only: [hexnum: 1]

  @message "Ice ice baby, too cold"

  def run(rng, name, g) do
    p = BigMath.nist_p()
    # The attacker rewrites g during the negotiation, so both sides accept the bad group.
    {alice, big_a, rng} = Dh.keygen(rng, p, g)
    {bob, big_b, rng} = Dh.keygen(rng, p, g)
    alice = Dh.finish(alice, big_b)
    bob = Dh.finish(bob, big_a)
    {packet, rng} = Dh.seal(rng, alice.s, @message)

    # What the attacker deduces from g and the public values alone.
    guess =
      case name do
        "1" -> 1
        "p" -> 0
        # g = p - 1: every power is 1 or p - 1; s = p - 1 only if both exponents are odd.
        "p-1" -> if big_a == p - 1 and big_b == p - 1, do: p - 1, else: 1
      end

    {%{g: name, A: hexnum(big_a), B: hexnum(big_b), s_guess: hexnum(guess),
       s_correct: guess == alice.s and alice.s == bob.s, attacker_reads: Dh.open_sealed(guess, packet)}, rng}
  end

  def solve do
    p = BigMath.nist_p()
    {cases, _rng} = Enum.map_reduce([{"1", 1}, {"p", p}, {"p-1", p - 1}], Rng.new(35), fn {name, g}, rng -> run(rng, name, g) end)
    broken = Enum.count(cases, &(&1.s_correct and &1.attacker_reads == @message))
    {"#{broken}/#{length(cases)}", %{message: @message, cases: cases}}
  end
end
