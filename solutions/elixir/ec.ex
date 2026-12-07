defmodule Ec do
  @moduledoc """
  Elliptic curves in short Weierstrass form y^2 = x^3 + a*x + b over GF(p), for challenges 59 and 61.

  A point is a tuple {x, y}; the point at infinity (the group identity) is nil.
  """
  import Bitwise
  import BigMath, only: [invmod: 2, pow: 3]

  @p 233_970_423_115_425_145_524_320_034_830_162_017_933
  @a -95051
  @b 11_279_326
  @g {182, 85_518_893_674_295_321_206_118_380_980_485_522_083}
  # The prime order of G.
  @n 29_246_302_889_428_143_187_362_802_287_225_875_743
  # Points on the whole curve: 8 * N.
  @order 233_970_423_115_425_145_498_902_418_297_807_005_944

  def p, do: @p
  def a, do: @a
  def b, do: @b
  def g, do: @g
  def n, do: @n
  def order, do: @order

  @doc "Point addition. Note that the curve's b never appears: the formulas work on any curve with this a."
  def add(p1, p2, a \\ @a, p \\ @p)
  def add(nil, p2, _a, _p), do: p2
  def add(p1, nil, _a, _p), do: p1

  def add({x1, y1} = p1, {x2, y2} = p2, a, p) do
    if x1 == x2 and Integer.mod(y1 + y2, p) == 0 do
      nil
    else
      m =
        if p1 == p2,
          do: Integer.mod((3 * x1 * x1 + a) * invmod(2 * y1, p), p),
          else: Integer.mod((y2 - y1) * invmod(x2 - x1, p), p)

      x3 = Integer.mod(m * m - x1 - x2, p)
      {x3, Integer.mod(m * (x1 - x3) - y1, p)}
    end
  end

  @doc "Scalar multiplication by double-and-add."
  def mul(k, point, a \\ @a, p \\ @p), do: mul(k, point, nil, a, p)
  defp mul(0, _point, result, _a, _p), do: result

  defp mul(k, point, result, a, p) do
    result = if (k &&& 1) == 1, do: add(result, point, a, p), else: result
    mul(k >>> 1, add(point, point, a, p), result, a, p)
  end

  def on_curve?(point, b \\ @b, a \\ @a, p \\ @p)
  def on_curve?(nil, _b, _a, _p), do: true
  def on_curve?({x, y}, b, a, p), do: Integer.mod(y * y - x * x * x - a * x - b, p) == 0

  @doc "A square root of n modulo the prime p by Tonelli–Shanks, or nil if n is not a square."
  def sqrt_mod(n, p) do
    n = Integer.mod(n, p)

    cond do
      n == 0 ->
        0

      pow(n, div(p - 1, 2), p) != 1 ->
        nil

      true ->
        {q, s} = split_twos(p - 1, 0)
        # The smallest non-residue.
        z = Enum.find(Stream.iterate(2, &(&1 + 1)), &(pow(&1, div(p - 1, 2), p) == p - 1))
        shanks(s, pow(z, q, p), pow(n, q, p), pow(n, div(q + 1, 2), p), p)
    end
  end

  # p - 1 = q * 2^s with q odd.
  defp split_twos(q, s) when (q &&& 1) == 1, do: {q, s}
  defp split_twos(q, s), do: split_twos(q >>> 1, s + 1)

  defp shanks(_m, _c, 1, r, _p), do: r

  defp shanks(m, c, t, r, p) do
    i = order_of_square(t, 0, p)
    b = pow(c, 1 <<< (m - i - 1), p)
    shanks(i, rem(b * b, p), rem(t * b * b, p), rem(r * b, p), p)
  end

  # The least i with t^(2^i) = 1.
  defp order_of_square(1, i, _p), do: i
  defp order_of_square(t, i, p), do: order_of_square(rem(t * t, p), i + 1, p)

  @doc "A pseudo-random point on y^2 = x^3 + a*x + b: pick x until the right-hand side is a non-zero square."
  def random_point(rng, b, a \\ @a, p \\ @p) do
    {x, rng} = BigMath.rand_below(rng, p)

    case sqrt_mod(x * x * x + a * x + b, p) do
      y when y in [nil, 0] -> random_point(rng, b, a, p)
      y -> {{x, y}, rng}
    end
  end
end
