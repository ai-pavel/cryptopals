defmodule C43 do
  @moduledoc """
  Challenge 43 — DSA key recovery from nonce.

  The nonce k must be secret and unpredictable. Here it is known to be below 2^16, so we try every
  k until g^k mod p mod q equals r, then solve the signing equation for the private key.
  """
  import Bitwise
  import BigMath, only: [hexnum: 1, pow: 3]

  @message "For those that envy a MC it can be hazardous to your health\n" <>
             "So be friendly, a matter of life and death, just like a etch-a-sketch\n"
  @y String.to_integer(
       "84ad4719d044495496a3201c8ff484feb45b962e7302e56a392aee4abab3e4bdebf2955b4736012f21a08084056b19bc" <>
         "d7fee56048e004e44984e2f411788efdc837a0d2e5abb7b555039fd243ac01f0fb2ed1dec568280ce678e931868d23eb" <>
         "095fde9d3779191b8c0299d6e07bbb283e6633451e535c45513b2d33c99ea17",
       16
     )
  @r 548_099_063_082_341_131_477_253_921_760_299_949_438_196_259_240
  @s 857_042_759_984_254_168_557_880_549_501_802_188_789_837_994_940
  @expected_fingerprint "0954edd5e0afe5542a4adf012611a91912a3ec16"

  # The first k whose g^k mod p mod q equals r (one multiplication per step), or -1.
  defp find_nonce(k, _gk) when k >= 1 <<< 16, do: -1

  defp find_nonce(k, gk) do
    gk = rem(gk * Dsa.g(), Dsa.p())
    if rem(gk, Dsa.q()) == @r, do: k, else: find_nonce(k + 1, gk)
  end

  def solve do
    # Our own DSA works: sign and verify with a fresh key.
    {x_own, rng} = BigMath.rand_below(Rng.new(43), Dsa.q() - 1)
    {k_own, _rng} = BigMath.rand_below(rng, Dsa.q() - 1)
    {x_own, k_own} = {x_own + 1, k_own + 1}
    h_own = Dsa.digest("hello, DSA")
    {r_own, s_own} = Dsa.sign(x_own, h_own, k_own)
    y_own = pow(Dsa.g(), x_own, Dsa.p())

    own = %{
      r: hexnum(r_own),
      s: hexnum(s_own),
      valid: Dsa.verify(y_own, h_own, r_own, s_own),
      tampered_valid: Dsa.verify(y_own, h_own + 1, r_own, s_own),
      key_from_known_nonce: Dsa.key_from_nonce(h_own, r_own, s_own, k_own) == x_own
    }

    # The attack: walk through g^k for k = 1, 2, ...
    h = Dsa.digest(@message)
    found = find_nonce(1, 1)
    x = Dsa.key_from_nonce(h, @r, @s, found)

    {Dsa.fingerprint(x),
     %{
       digest: hexnum(h),
       own: own,
       k: found,
       x: hexnum(x),
       public_key_matches: pow(Dsa.g(), x, Dsa.p()) == @y,
       resigned_matches: Dsa.sign(x, h, found) == {@r, @s},
       fingerprint: Dsa.fingerprint(x),
       fingerprint_ok: Dsa.fingerprint(x) == @expected_fingerprint
     }}
  end
end
