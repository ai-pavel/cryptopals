defmodule BigMath do
  @moduledoc "Big-number helpers for the public-key challenges: Diffie–Hellman, SRP, RSA."
  import Bitwise

  # The 1536-bit MODP group from RFC 3526, as given in challenge 33.
  @nist_p String.to_integer(
            "ffffffffffffffffc90fdaa22168c234c4c6628b80dc1cd129024e088a67cc74020bbea63b139b22514a08798e3404dd" <>
              "ef9519b3cd3a431b302b0a6df25f14374fe1356d6d51c245e485b576625e7ec6f44c42e9a637ed6b0bff5cb6f406b7ed" <>
              "ee386bfb5a899fa5ae9f24117c4b1fe649286651ece45b3dc2007cb8a163bf0598da48361c55d39a69163fa8fd24cf5f" <>
              "83655d23dca3ad961c62f356208552bb9ed529077096966d670c354e4abc9804f1746c08ca237327ffffffffffffffff",
            16
          )
  @small_primes [2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37]

  def nist_p, do: @nist_p
  def nist_g, do: 2

  @doc "Minimal big-endian bytes; zero is the empty binary."
  def to_bytes(0), do: <<>>
  def to_bytes(n), do: :binary.encode_unsigned(n)

  def from_bytes(data), do: :binary.decode_unsigned(data)

  @doc "Numbers travel through the trace as lowercase hex strings without a prefix."
  def hexnum(n), do: Integer.to_string(n, 16) |> String.downcase()

  def bit_length(0), do: 0
  def bit_length(n), do: n |> Integer.digits(2) |> length()

  def byte_length(n), do: div(bit_length(n) + 7, 8)

  @doc "base^exp mod m (base may be negative). The exponentiation itself is OpenSSL's."
  def pow(base, exp, m), do: :crypto.mod_pow(Integer.mod(base, m), exp, m) |> :binary.decode_unsigned()

  @doc "A reproducible \"random\" number in [0, n): enough bytes from the generator, reduced mod n."
  def rand_below(rng, n) do
    {bytes, rng} = Rng.bytes(rng, byte_length(n))
    {Integer.mod(from_bytes(bytes), n), rng}
  end

  def sha256(data), do: :crypto.hash(:sha256, data)
  def hmac_sha256(key, message), do: :crypto.mac(:hmac, :sha256, key, message)

  @doc "Extended Euclid: returns {g, x, y} with a*x + b*y = g = gcd(a, b)."
  def egcd(a, b), do: egcd(a, b, 1, 0, 0, 1)
  defp egcd(a, 0, x0, y0, _x1, _y1), do: {a, x0, y0}

  defp egcd(a, b, x0, y0, x1, y1) do
    q = Integer.floor_div(a, b)
    egcd(b, a - q * b, x1, y1, x0 - q * x1, y0 - q * y1)
  end

  @doc "The multiplicative inverse of a modulo m; raises if it does not exist."
  def invmod(a, m) do
    case egcd(Integer.mod(a, m), m) do
      {1, x, _} -> Integer.mod(x, m)
      _ -> raise ArgumentError, "no inverse"
    end
  end

  @doc "Miller–Rabin with twelve fixed bases, so every language agrees on the answer."
  def probable_prime?(n) when n < 2, do: false

  def probable_prime?(n) do
    case Enum.find(@small_primes, &(rem(n, &1) == 0)) do
      nil ->
        {d, r} = split_twos(n - 1, 0)
        Enum.all?(@small_primes, &witness_passes?(pow(&1, d, n), r - 1, n))

      p ->
        n == p
    end
  end

  # n - 1 = d * 2^r with d odd.
  defp split_twos(d, r) when band(d, 1) == 1, do: {d, r}
  defp split_twos(d, r), do: split_twos(d >>> 1, r + 1)

  # Squares x up to `left` times, looking for n - 1.
  defp witness_passes?(1, _left, _n), do: true
  defp witness_passes?(x, _left, n) when x == n - 1, do: true
  defp witness_passes?(_x, 0, _n), do: false
  defp witness_passes?(x, left, n), do: witness_passes?(rem(x * x, n), left - 1, n)

  @doc "A prime of exactly `bits` bits with p = 2 (mod 3), so that e = 3 is invertible mod p - 1."
  def gen_prime(rng, bits \\ 256) do
    {bytes, rng} = Rng.bytes(rng, div(bits, 8))
    {next_prime(from_bytes(bytes) ||| 1 <<< (bits - 1) ||| 1), rng}
  end

  defp next_prime(n) do
    if rem(n, 3) == 2 and probable_prime?(n), do: n, else: next_prime(n + 2)
  end

  @doc "RSA key with e = 3 from two `bits`-bit primes."
  def rsa_keygen(rng, bits \\ 256) do
    {p, rng} = gen_prime(rng, bits)
    {q, rng} = gen_prime(rng, bits)
    {%{p: p, q: q, n: p * q, e: 3, d: invmod(3, (p - 1) * (q - 1))}, rng}
  end

  @doc "Integer cube root (floor) by binary search."
  def icbrt(n), do: icbrt(n, 0, 1 <<< (div(bit_length(n) + 2, 3) + 1))
  defp icbrt(_n, lo, hi) when lo >= hi, do: lo

  defp icbrt(n, lo, hi) do
    mid = div(lo + hi + 1, 2)
    if mid * mid * mid <= n, do: icbrt(n, mid, hi), else: icbrt(n, lo, mid - 1)
  end

  @doc "c^d mod n computed through the two prime factors (CRT), about four times faster."
  def rsa_decrypt(%{p: p, q: q, d: d, n: n}, c) do
    mp = pow(rem(c, p), rem(d, p - 1), p)
    mq = pow(rem(c, q), rem(d, q - 1), q)
    Integer.mod(mq + q * Integer.mod((mp - mq) * invmod(q, p), p), n)
  end

  @doc "Ceiling division, correct for negative numerators too."
  def ceil_div(a, b), do: -Integer.floor_div(-a, b)
end
