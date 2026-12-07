defmodule Subgroup do
  @moduledoc """
  Small-subgroup confinement and Pollard's kangaroo, shared by challenges 57 and 58.

  Both work in the multiplicative group modulo a prime p, where g generates a subgroup of prime order q.
  Bob is a map; he and the generator are threaded through by the caller.
  """
  import Bitwise
  import BigMath, only: [pow: 3]

  @message "crazy flamboyant for the rap enjoyment"

  @doc "Primes below `limit` that divide n exactly once (repeated factors are skipped)."
  def small_factors(n, limit \\ 1 <<< 16) do
    {factors, _n} =
      Enum.reduce(2..(limit - 1), {[], n}, fn d, {out, n} ->
        case divide_out(n, d, 0) do
          {n, 1} -> {[d | out], n}
          {n, _count} -> {out, n}
        end
      end)

    Enum.reverse(factors)
  end

  defp divide_out(n, d, count) when rem(n, d) == 0, do: divide_out(div(n, d), d, count + 1)
  defp divide_out(n, _d, count), do: {n, count}

  @doc "Combines x = r_i (mod m_i) for pairwise coprime moduli into {x mod (product of m_i), product}."
  def crt(residues, moduli) do
    {x, m} =
      Enum.zip_reduce(residues, moduli, {0, 1}, fn r, mod, {x, m} ->
        # Shift x by a multiple of m to fix it mod `mod`.
        {x + m * Integer.mod((r - x) * BigMath.invmod(m, mod), mod), m * mod}
      end)

    {Integer.mod(x, m), m}
  end

  def mac(key, message), do: BigMath.hmac_sha256(BigMath.to_bytes(key), message)

  @doc "Bob completes a key agreement with whatever public key he is given — he never checks its order."
  def bob(rng, p, g, q) do
    {secret, rng} = BigMath.rand_below(rng, q)
    {%{p: p, secret: secret, public: pow(g, secret, p), queries: 0}, rng}
  end

  @doc "Bob's answer to the public key h: {{message, tag}, bob}."
  def respond(bob, h) do
    {{@message, mac(pow(h, bob.secret, bob.p), @message)}, %{bob | queries: bob.queries + 1}}
  end

  @doc """
  Learns Bob's secret modulo each small factor r, until the product of the factors exceeds `enough`.

  Returns {{secret mod product, product, trace}, bob, rng}. If the factors run out first, the product is smaller.
  """
  def confine(rng, bob, p, factors, enough) do
    {steps, bob, rng} = confine(rng, bob, p, factors, enough, 1, [])
    steps = Enum.reverse(steps)
    {x, m} = crt(Enum.map(steps, & &1.residue), Enum.map(steps, & &1.r))
    {{x, m, steps}, bob, rng}
  end

  defp confine(rng, bob, _p, [], _enough, _product, steps), do: {steps, bob, rng}
  defp confine(rng, bob, _p, _factors, enough, product, steps) when product > enough, do: {steps, bob, rng}

  defp confine(rng, bob, p, [r | factors], enough, product, steps) do
    {h, rng} = element_of_order(rng, p, r)
    {{message, tag}, bob} = respond(bob, h)
    # Only r values are possible for h^x.
    residue = find_residue(message, tag, h, p, 1, 0)
    step = %{r: r, residue: residue, tries: residue + 1}
    confine(rng, bob, p, factors, enough, product * r, [step | steps])
  end

  # An element of order r: a random element raised to (p - 1) / r, unless that gives 1.
  defp element_of_order(rng, p, r) do
    {e, rng} = BigMath.rand_below(rng, p - 1)

    case pow(1 + e, div(p - 1, r), p) do
      1 -> element_of_order(rng, p, r)
      h -> {h, rng}
    end
  end

  defp find_residue(message, tag, h, p, k, residue) do
    if mac(k, message) == tag,
      do: residue,
      else: find_residue(message, tag, h, p, rem(k * h, p), residue + 1)
  end

  @doc "Integer square root (floor) by Newton's method."
  def isqrt(n) when n < 2, do: n
  def isqrt(n), do: newton(n, 1 <<< div(BigMath.bit_length(n) + 1, 2))

  defp newton(n, x) do
    y = div(x + div(n, x), 2)
    if y >= x, do: x, else: newton(n, y)
  end

  @doc """
  Finds the index of y to the base g, known to lie in [a, b], in about sqrt(b - a) steps.

  A tame kangaroo starts from g^b and sets a trap where it stops; a wild one starts from y.
  Both jump by 2^(position mod k), so once their paths meet they stay together.
  Returns %{index, k, tame_steps, wild_steps}.
  """
  def kangaroo(p, g, y, a, b) do
    # A mean jump of about half the square root.
    half_root = div(isqrt(b - a), 2)
    k = Stream.iterate(1, &(&1 + 1)) |> Enum.find(fn k -> div((1 <<< k) - 1, k) >= half_root end)
    kangaroo(p, g, y, a, b, k)
  end

  defp kangaroo(p, g, y, a, b, k) do
    # Jump j: the distance 2^j and the factor g^(2^j).
    jumps = List.to_tuple(for j <- 0..(k - 1), do: {1 <<< j, pow(g, 1 <<< j, p)})
    # The tame kangaroo makes four times the mean jump size in steps.
    n = div(4 * ((1 <<< k) - 1), k)
    {xt, yt} = tame(n, 0, pow(g, b, p), jumps, k, p)

    case wild(0, y, 0, b - a + xt, yt, jumps, k, p) do
      {:caught, xw, wild_steps} -> %{index: b + xt - xw, k: k, tame_steps: n, wild_steps: wild_steps}
      # The wild one jumped past the trap: change the jumps.
      :escaped -> kangaroo(p, g, y, a, b, k + 1)
    end
  end

  defp tame(0, x, y, _jumps, _k, _p), do: {x, y}

  defp tame(left, x, y, jumps, k, p) do
    {dist, factor} = elem(jumps, rem(y, k))
    tame(left - 1, x + dist, rem(y * factor, p), jumps, k, p)
  end

  defp wild(x, _y, _steps, limit, _trap, _jumps, _k, _p) when x >= limit, do: :escaped

  defp wild(x, y, steps, limit, trap, jumps, k, p) do
    {dist, factor} = elem(jumps, rem(y, k))
    y = rem(y * factor, p)

    if y == trap,
      do: {:caught, x + dist, steps + 1},
      else: wild(x + dist, y, steps + 1, limit, trap, jumps, k, p)
  end
end
