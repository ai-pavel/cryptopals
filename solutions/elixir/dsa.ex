defmodule Dsa do
  @moduledoc "DSA signing and verification, shared by challenges 43–45. Parameters are from challenge 43."
  import BigMath, only: [invmod: 2, pow: 3]

  @p String.to_integer(
       "800000000000000089e1855218a0e7dac38136ffafa72eda7859f2171e25e65eac698c1702578b07dc2a1076da241c76" <>
         "c62d374d8389ea5aeffd3226a0530cc565f3bf6b50929139ebeac04f48c3c84afb796d61e5a4f9a8fda812ab59494232" <>
         "c7d2b4deb50aa18ee9e132bfa85ac4374d7f9091abc3d015efc871a584471bb1",
       16
     )
  @q String.to_integer("f4f47f05794b256174bba6e9b396a7707e563c5b", 16)
  @g String.to_integer(
       "5958c9d3898b224b12672c0b98e06c60df923cb8bc999d119458fef538b8fa4046c8db53039db620c094c9fa077ef389" <>
         "b5322a559946a71903f990f1f7e0e025e2d7f7cf494aff1a0470f5b64c36b625a097f1651fe775323556fe00b3608c88" <>
         "7892878480e99041be601a62166ca6894bdd41a7054ec89f756ba9fc95302291",
       16
     )

  def p, do: @p
  def q, do: @q
  def g, do: @g

  def digest(message), do: message |> Hashes.sha1() |> BigMath.from_bytes()

  @doc "Signs the hash h with private key x and nonce k: {r, s}. strict: false skips the r != 0 check."
  def sign(x, h, k, g \\ @g, strict \\ true) do
    r = rem(pow(g, k, @p), @q)
    s = rem(invmod(k, @q) * (h + x * r), @q)
    if strict and (r == 0 or s == 0), do: raise(ArgumentError, "unusable nonce")
    {r, s}
  end

  @doc "strict: false models an implementation that forgets to check 0 < r < q."
  def verify(y, h, r, s, g \\ @g, strict \\ true) do
    if strict and not (r > 0 and r < @q and s > 0 and s < @q) do
      false
    else
      w = invmod(s, @q)
      v = pow(g, rem(h * w, @q), @p) * pow(y, rem(r * w, @q), @p) |> rem(@p) |> rem(@q)
      v == r
    end
  end

  @doc "x = (s*k - h) / r mod q: knowing one nonce gives away the private key."
  def key_from_nonce(h, r, s, k), do: Integer.mod((s * k - h) * invmod(r, @q), @q)

  @doc "SHA-1 of the key written as lowercase hex text, as the challenge defines it."
  def fingerprint(x), do: x |> BigMath.hexnum() |> Hashes.sha1() |> Lib.hex()
end
