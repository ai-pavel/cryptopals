defmodule C33 do
  @moduledoc """
  Challenge 33 — Implement Diffie-Hellman.

  Each side keeps a secret exponent and publishes g^secret mod p. Raising the other side's public
  value to your own secret gives the same number on both sides.
  """
  import BigMath, only: [pow: 3, rand_below: 2]

  def exchange(rng, p, g) do
    {a, rng} = rand_below(rng, p)
    {b, rng} = rand_below(rng, p)
    big_a = pow(g, a, p)
    big_b = pow(g, b, p)
    {%{p: p, g: g, a: a, b: b, A: big_a, B: big_b, s_alice: pow(big_b, a, p), s_bob: pow(big_a, b, p)}, rng}
  end

  def solve do
    rng = Rng.new(33)
    {small, rng} = exchange(rng, 37, 5)
    {big, _rng} = exchange(rng, BigMath.nist_p(), BigMath.nist_g())
    # 128 bits of key material from the shared secret.
    key = big.s_alice |> BigMath.to_bytes() |> Hashes.sha1() |> binary_part(0, 16)

    {Lib.hex(key),
     %{
       small: small,
       big: Map.new(big, fn {k, v} -> {k, BigMath.hexnum(v)} end),
       match: small.s_alice == small.s_bob and big.s_alice == big.s_bob,
       key: Lib.hex(key)
     }}
  end
end
