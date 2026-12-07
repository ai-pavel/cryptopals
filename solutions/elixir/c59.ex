defmodule C59 do
  @moduledoc """
  Challenge 59 — Elliptic Curve Diffie-Hellman and Invalid-Curve Attacks.

  The point addition formulas never use the curve's b. If Alice does not check that the point she
  receives is on her curve, we can send points from other curves (same a, different b) that have
  small-order subgroups, learn her secret modulo each small order, and combine the residues.
  """
  import BigMath, only: [hexnum: 1, bit_length: 1]

  @message "crazy flamboyant for the rap enjoyment"
  # Curves that differ from ours only in b, with the number of points on each (given in the statement).
  @weak_curves [
    {210, 233_970_423_115_425_145_550_826_547_352_470_124_412},
    {504, 233_970_423_115_425_145_544_350_131_142_039_591_210},
    {727, 233_970_423_115_425_145_545_378_039_958_152_057_148}
  ]

  def mac(nil, message), do: BigMath.hmac_sha256("O", message)
  def mac({x, y}, message), do: BigMath.hmac_sha256("#{x},#{y}", message)

  defp secret(rng) do
    {s, rng} = BigMath.rand_below(rng, Ec.n() - 1)
    {1 + s, rng}
  end

  # A point of order r on the weak curve y^2 = x^3 + a*x + b with `order` points.
  defp point_of_order(rng, b, order, r) do
    {point, rng} = Ec.random_point(rng, b)

    case Ec.mul(div(order, r), point) do
      nil -> point_of_order(rng, b, order, r)
      h -> {h, rng}
    end
  end

  # k runs through 0*h, 1*h, 2*h, ... until its MAC matches.
  defp find_residue(tag, h, k, residue) do
    if mac(k, @message) == tag, do: residue, else: find_residue(tag, h, Ec.add(k, h), residue + 1)
  end

  def solve do
    rng = Rng.new(59)

    # A normal handshake works: both sides derive the same point.
    {a_secret, rng} = secret(rng)
    {b_secret, rng} = secret(rng)
    handshake_ok = Ec.mul(a_secret, Ec.mul(b_secret, Ec.g())) == Ec.mul(b_secret, Ec.mul(a_secret, Ec.g()))

    # Alice answers any point with a MAC keyed by secret * point; she never validates the point.
    {secret, rng} = secret(rng)
    alice = fn point -> mac(Ec.mul(secret, point), @message) end

    {steps, _product, _rng} =
      for {b, order} <- @weak_curves, r <- Subgroup.small_factors(order), reduce: {[], 1, rng} do
        {steps, product, rng} ->
          if r == 2 or Enum.any?(steps, &(&1.r == r)) or product > Ec.n() do
            {steps, product, rng}
          else
            {h, rng} = point_of_order(rng, b, order, r)
            residue = find_residue(alice.(h), h, nil, 0)

            step = %{
              b: b,
              r: r,
              x: hexnum(elem(h, 0)),
              on_real_curve: Ec.on_curve?(h),
              on_weak_curve: Ec.on_curve?(h, b),
              residue: residue
            }

            {[step | steps], product * r, rng}
          end
      end

    steps = Enum.reverse(steps)
    {x, modulus} = Subgroup.crt(Enum.map(steps, & &1.residue), Enum.map(steps, & &1.r))

    {hexnum(x),
     %{
       base_order_is_n: Ec.mul(Ec.n(), Ec.g()) == nil,
       handshake_ok: handshake_ok,
       real_b: Ec.b(),
       steps: steps,
       # Alice is asked once per step.
       queries: length(steps),
       modulus_bits: bit_length(modulus),
       n_bits: bit_length(Ec.n()),
       secret: hexnum(x),
       correct: x == secret
     }}
  end
end
