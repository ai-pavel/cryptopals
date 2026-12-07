defmodule C39 do
  @moduledoc """
  Challenge 39 — Implement RSA.

  Key generation needs a modular inverse (extended Euclid, written by hand); encryption and
  decryption are a single modular exponentiation each.
  """
  import BigMath, only: [hexnum: 1, invmod: 2, pow: 3]

  @message "RSA is just modular exponentiation"

  @doc "The rows of extended Euclid, for the visualization."
  def egcd_steps(a, b, x0 \\ 1, x1 \\ 0)
  def egcd_steps(a, 0, x0, _x1), do: [%{a: a, b: 0, q: 0, x: x0}]

  def egcd_steps(a, b, x0, x1) do
    q = div(a, b)
    [%{a: a, b: b, q: q, x: x0} | egcd_steps(b, a - q * b, x1, x0 - q * x1)]
  end

  def solve do
    # A toy key from a prime table, small enough to follow by hand.
    {p, q, e} = {71, 89, 3}
    {n, et} = {p * q, (p - 1) * (q - 1)}
    d = invmod(e, et)
    c = pow(42, e, n)
    small = %{p: p, q: q, n: n, et: et, e: e, d: d, m: 42, c: c, back: pow(c, d, n)}

    # A real-sized key: two 256-bit primes.
    {key, _rng} = BigMath.rsa_keygen(Rng.new(39))
    m = BigMath.from_bytes(@message)
    c = pow(m, key.e, key.n)
    back = BigMath.to_bytes(pow(c, key.d, key.n))

    {back,
     %{
       invmod_check: %{a: 17, m: 3120, result: invmod(17, 3120), expected: 2753},
       egcd: egcd_steps(17, 3120),
       small: small,
       big: %{p: hexnum(key.p), q: hexnum(key.q), n: hexnum(key.n), e: 3, d: hexnum(key.d), m: hexnum(m), c: hexnum(c)},
       decrypted: back
     }}
  end
end
