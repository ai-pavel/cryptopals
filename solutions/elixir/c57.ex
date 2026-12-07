defmodule C57 do
  @moduledoc """
  Challenge 57 — Diffie-Hellman Revisited: Small Subgroup Confinement.

  The group modulo p has small subgroups besides the intended one of order q. If Bob accepts a
  "public key" of small order r, his answer depends only on his secret modulo r, which we can find
  by trying all r values. Enough such residues determine the whole secret (Chinese Remainder Theorem).
  """
  import BigMath, only: [hexnum: 1, bit_length: 1]

  @p 7_199_773_997_391_911_030_609_999_317_773_941_274_322_764_333_428_698_921_736_339_643_928_346_453_700_085_358_802_973_900_485_592_910_475_480_089_726_140_708_102_474_957_429_903_531_369_589_969_318_716_771
  @g 4_565_356_397_095_740_655_436_854_503_483_826_832_136_106_141_639_563_487_732_438_195_343_690_437_606_117_828_318_042_418_238_184_896_212_352_329_118_608_100_083_187_535_033_402_010_599_512_641_674_644_143
  @q 236_234_353_446_506_858_198_510_045_061_214_171_961

  def solve do
    {bob, rng} = Subgroup.bob(Rng.new(57), @p, @g, @q)
    factors = Subgroup.small_factors(div(@p - 1, @q))
    {{x, modulus, steps}, bob, _rng} = Subgroup.confine(rng, bob, @p, factors, @q)

    {hexnum(x),
     %{
       q_bits: bit_length(@q),
       factors: factors,
       steps: steps,
       modulus_bits: bit_length(modulus),
       queries: bob.queries,
       mac_checks: steps |> Enum.map(& &1.tries) |> Enum.sum(),
       secret: hexnum(x),
       correct: x == bob.secret
     }}
  end
end
