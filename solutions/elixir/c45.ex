defmodule C45 do
  @moduledoc """
  Challenge 45 — DSA parameter tampering.

  If an attacker may choose the generator g, signatures stop meaning anything:
  g = 0 makes r = 0 and every signature valid for every message (if r is not range-checked);
  g = p + 1 behaves like 1, and one "magic" signature validates any message under any public key.
  """
  import BigMath, only: [hexnum: 1, pow: 3]

  @messages ["Hello, world", "Goodbye, world"]

  # 1 + rand_below(q - 1): a number in [1, q).
  defp draw(rng) do
    {v, rng} = BigMath.rand_below(rng, Dsa.q() - 1)
    {v + 1, rng}
  end

  def solve do
    {p, q} = {Dsa.p(), Dsa.q()}
    {x, rng} = draw(Rng.new(45))
    {k, rng} = draw(rng)

    # g = 0: the public key and every r collapse to 0.
    g0 = 0
    y0 = pow(g0, x, p)
    {r0, s0} = Dsa.sign(x, Dsa.digest(hd(@messages)), k, g0, false)

    zero = %{
      y: hexnum(y0),
      r: hexnum(r0),
      s: hexnum(s0),
      accepts: for(m <- @messages, do: Dsa.verify(y0, Dsa.digest(m), r0, s0, g0, false)),
      strict_accepts: for(m <- @messages, do: Dsa.verify(y0, Dsa.digest(m), r0, s0, g0))
    }

    # g = p + 1: r = (y^z mod p) mod q and s = r / z work for any z, any message, any key.
    g1 = p + 1
    y1 = pow(g1, x, p)
    {z, _rng} = draw(rng)
    r1 = rem(pow(y1, z, p), q)
    s1 = rem(r1 * BigMath.invmod(z, q), q)

    one = %{
      y: hexnum(y1),
      z: hexnum(z),
      r: hexnum(r1),
      s: hexnum(s1),
      accepts: for(m <- @messages, do: Dsa.verify(y1, Dsa.digest(m), r1, s1, g1))
    }

    forged = Enum.count(zero.accepts ++ one.accepts, & &1)
    {"#{forged}/4", %{messages: @messages, g_zero: zero, g_p_plus_1: one}}
  end
end
