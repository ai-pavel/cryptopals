defmodule C61 do
  @moduledoc """
  Challenge 61 — Duplicate-Signature Key Selection in ECDSA (and RSA).

  A valid signature does not prove who signed. If the verifier lets a key carry its own parameters,
  anyone can construct a different public key under which someone else's signature verifies:
  in ECDSA by choosing the base point, in RSA by choosing a modulus where discrete logarithms are easy.
  """
  import Bitwise
  import BigMath, only: [hexnum: 1, invmod: 2, pow: 3]

  @message "I, Alice, wrote this"
  @asn1_sha1 Base.decode16!("3021300906052B0E03021A05000414")
  # The odd primes below 2000, by trial division.
  @small_primes for(n <- 3..1999//2, Enum.all?(3..43//2, &(&1 >= n or rem(n, &1) != 0)), do: n)
                |> List.to_tuple()
  @prime_bits 260

  defp n, do: Ec.n()

  def digest(message), do: rem(BigMath.from_bytes(BigMath.sha256(message)), n())

  def ecdsa_sign(message, d, k) do
    {x, _} = Ec.mul(k, Ec.g())
    r = rem(x, n())
    {r, rem((digest(message) + d * r) * invmod(k, n()), n())}
  end

  def ecdsa_verify(message, {r, s}, public, base \\ Ec.g()) do
    w = invmod(s, n())

    case Ec.add(Ec.mul(rem(digest(message) * w, n()), base), Ec.mul(rem(r * w, n()), public)) do
      nil -> false
      {x, _} -> rem(x, n()) == r
    end
  end

  @doc "PKCS#1 v1.5 signature block: 00 01 FF .. FF 00 ASN.1 SHA-1 digest."
  def pad(message, size) do
    tail = <<0>> <> @asn1_sha1 <> Hashes.sha1(message)
    BigMath.from_bytes(<<0, 1>> <> :binary.copy(<<0xFF>>, size - 2 - byte_size(tail)) <> tail)
  end

  @doc """
  A prime p = 2 * (product of distinct small primes) + 1 for which every number in `roots` is a
  primitive root. Returns {{p, the small primes, candidates tried}, rng}.
  """
  def smooth_prime(rng, banned, roots, tries \\ 1) do
    {chosen, product, rng} = pick(rng, banned, [], 2)
    p = product + 1

    if BigMath.probable_prime?(p) and
         Enum.all?(for g <- roots, f <- [2 | chosen], do: pow(g, div(p - 1, f), p) != 1),
       do: {{p, Enum.sort(chosen), tries}, rng},
       else: smooth_prime(rng, banned, roots, tries + 1)
  end

  # Multiplies in random small primes (each at most once, none banned) until the product has @prime_bits bits.
  defp pick(rng, _banned, chosen, product) when product >= 1 <<< (@prime_bits - 1),
    do: {Enum.reverse(chosen), product, rng}

  defp pick(rng, banned, chosen, product) do
    {i, rng} = Rng.randint(rng, 0, tuple_size(@small_primes) - 1)
    f = elem(@small_primes, i)

    if f in chosen or f in banned,
      do: pick(rng, banned, chosen, product),
      else: pick(rng, banned, [f | chosen], product * f)
  end

  @doc "Pohlig–Hellman: log of y to the base g modulo p - 1, one small prime factor at a time."
  def dlog_smooth(g, y, p, factors) do
    residues =
      for f <- factors do
        # Both now live in the subgroup of order f.
        {gf, yf} = {pow(g, div(p - 1, f), p), pow(y, div(p - 1, f), p)}
        Stream.iterate(1, &rem(&1 * gf, p)) |> Enum.find_index(&(&1 == yf))
      end

    Subgroup.crt(residues, factors) |> elem(0)
  end

  # A pseudo-random number in [1, n).
  defp scalar(rng) do
    {v, rng} = BigMath.rand_below(rng, n() - 1)
    {1 + v, rng}
  end

  defp point_hex({x, y}), do: [hexnum(x), hexnum(y)]

  def solve do
    rng = Rng.new(61)

    # --- ECDSA: Alice signs; Eve builds a key with a different base point for the same signature.
    {d, rng} = scalar(rng)
    q_alice = Ec.mul(d, Ec.g())
    {k, rng} = scalar(rng)
    {r, s} = sig = ecdsa_sign(@message, d, k)
    {d_eve, rng} = scalar(rng)
    {u1, u2} = {rem(digest(@message) * invmod(s, n()), n()), rem(r * invmod(s, n()), n())}
    # The point the verifier reconstructs.
    big_r = Ec.add(Ec.mul(u1, Ec.g()), Ec.mul(u2, q_alice))
    g_eve = Ec.mul(invmod(u1 + u2 * d_eve, n()), big_r)
    q_eve = Ec.mul(d_eve, g_eve)

    ecdsa = %{
      r: hexnum(r),
      s: hexnum(s),
      alice_key: point_hex(q_alice),
      eve_base: point_hex(g_eve),
      eve_key: point_hex(q_eve),
      alice_verifies: ecdsa_verify(@message, sig, q_alice),
      eve_verifies: ecdsa_verify(@message, sig, q_eve, g_eve),
      eve_base_has_order_n: Ec.mul(n(), g_eve) == nil,
      keys_differ: q_eve != q_alice
    }

    # --- RSA: Alice signs with her key; Eve finds (e', N') with s^e' = pad(m) mod N'.
    {key, rng} = BigMath.rsa_keygen(rng)
    padded = pad(@message, BigMath.byte_length(key.n))
    signature = pow(padded, key.d, key.n)
    {{p, p_factors, p_tries}, rng} = smooth_prime(rng, [], [signature, padded])
    {{q, q_factors, q_tries}, _rng} = smooth_prime(rng, p_factors, [signature, padded])
    ep = dlog_smooth(signature, padded, p, [2 | p_factors])
    eq = dlog_smooth(signature, padded, q, [2 | q_factors])
    # p - 1 and q - 1 share only the factor 2.
    {e_eve, _} = Subgroup.crt([ep, rem(eq, div(q - 1, 2))], [p - 1, div(q - 1, 2)])
    n_eve = p * q

    rsa = %{
      alice_n: hexnum(key.n),
      signature: hexnum(signature),
      alice_verifies: pow(signature, key.e, key.n) == padded,
      p: hexnum(p),
      q: hexnum(q),
      p_factors: p_factors,
      q_factors: q_factors,
      candidates_tried: p_tries + q_tries,
      eve_e: hexnum(e_eve),
      eve_n: hexnum(n_eve),
      eve_n_larger: n_eve > key.n,
      eve_verifies: pow(signature, e_eve, n_eve) == padded,
      eve_has_private_key: pow(pow(padded, e_eve, n_eve), invmod(e_eve, (p - 1) * (q - 1)), n_eve) == padded
    }

    forged = Enum.count([ecdsa.eve_verifies, rsa.eve_verifies], & &1)
    {"#{forged}/2", %{message: @message, ecdsa: ecdsa, rsa: rsa}}
  end
end
