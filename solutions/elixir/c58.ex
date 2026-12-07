defmodule C58 do
  @moduledoc """
  Challenge 58 — Pollard's Method for Catching Kangaroos.

  When a discrete logarithm is known to lie in an interval, it can be found in about the square
  root of the interval's size. Combined with the residues from small-subgroup confinement, this
  recovers a secret even when the small subgroups reveal only part of it.
  """
  import Bitwise
  import BigMath, only: [hexnum: 1, bit_length: 1, pow: 3]

  @p 11_470_374_874_925_275_658_116_663_507_232_161_402_086_650_258_453_896_274_534_991_676_898_999_262_641_581_519_101_074_740_642_369_848_233_294_239_851_519_212_341_844_337_347_119_899_874_391_456_329_785_623
  @q 335_062_023_296_420_808_191_071_248_367_701_059_461
  @g 622_952_335_333_961_296_978_159_266_084_741_085_889_881_358_738_459_939_978_290_179_936_063_635_566_740_258_555_167_783_009_058_567_397_963_466_103_140_082_647_486_611_657_350_811_560_630_587_013_183_357
  @y_20 7_760_073_848_032_689_505_395_005_705_677_365_876_654_629_189_298_052_775_754_597_607_446_617_558_600_394_076_764_814_236_081_991_643_094_239_886_772_481_052_254_010_323_780_165_093_955_236_429_914_607_119
  @y_40 9_388_897_478_013_399_550_694_114_614_498_790_691_034_187_453_089_355_259_602_614_074_132_918_843_899_833_277_397_448_144_245_883_225_611_726_912_025_846_772_975_325_932_794_909_655_215_329_941_809_013_733

  def solve do
    # The two sample targets from the statement.
    samples =
      for {bits, y} <- [{20, @y_20}, {40, @y_40}] do
        run = Subgroup.kangaroo(@p, @g, y, 0, 1 <<< bits)
        Map.merge(run, %{range_bits: bits, correct: pow(@g, run.index, @p) == y})
      end

    # Bob again: the small subgroups give only x mod r this time.
    {bob, rng} = Subgroup.bob(Rng.new(58), @p, @g, @q)
    factors = Subgroup.small_factors(div(@p - 1, @q))
    {{n, r, steps}, _bob, _rng} = Subgroup.confine(rng, bob, @p, factors, @q)
    # x = n + m*r with 0 <= m <= (q-1)/r, so y * g^-n = (g^r)^m: a logarithm in a short interval.
    y_shifted = rem(bob.public * pow(@g, @q - n, @p), @p)
    run = Subgroup.kangaroo(@p, pow(@g, r, @p), y_shifted, 0, div(@q - 1, r))
    x = n + run.index * r

    {hexnum(x),
     %{
       samples: samples,
       steps: steps,
       known_bits: bit_length(r),
       q_bits: bit_length(@q),
       residue: hexnum(n),
       range_bits: bit_length(div(@q - 1, r)),
       kangaroo: %{k: run.k, tame_steps: run.tame_steps, wild_steps: run.wild_steps, m: hexnum(run.index)},
       secret: hexnum(x),
       correct: x == bob.secret
     }}
  end
end
