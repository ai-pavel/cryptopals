defmodule Mt do
  @moduledoc """
  MT19937 (32-bit Mersenne Twister), written from the reference pseudocode.

  The generator is immutable, like Rng: every draw returns {value, gen}. The 624-word state is a
  tuple, so reading a word is O(1); a twist rebuilds the whole state in a few list passes.
  """
  import Bitwise

  defstruct [:mt, :index]

  @n 624
  @m 397
  @mask 0xFFFFFFFF

  def n, do: @n

  @doc "The four tempering steps, returned one by one so they can be shown."
  def temper_stages(y) do
    y1 = bxor(y, y >>> 11)
    y2 = bxor(y1, band(y1 <<< 7, 0x9D2C5680))
    y3 = bxor(y2, band(y2 <<< 15, 0xEFC60000))
    y4 = bxor(y3, y3 >>> 18)
    [y1, y2, y3, y4]
  end

  def temper(y), do: y |> temper_stages() |> List.last()

  @doc "Inverts the tempering steps in reverse order; returns each intermediate value."
  def untemper_stages(y) do
    # A shift by >= 16 undoes itself in one step; same for a left shift by 15 with this mask.
    y3 = bxor(y, y >>> 18)
    y2 = bxor(y3, band(y3 <<< 15, 0xEFC60000))
    # A 7-bit shift needs 32/7 rounds to propagate.
    y1 = Enum.reduce(1..4, y2, fn _, acc -> bxor(y2, band(acc <<< 7, 0x9D2C5680)) end)
    # An 11-bit shift needs 32/11 rounds.
    y0 = Enum.reduce(1..2, y1, fn _, acc -> bxor(y1, acc >>> 11) end)
    [y3, y2, y1, y0]
  end

  def untemper(y), do: y |> untemper_stages() |> List.last()

  # (1812433253 * x) mod 2^32 without leaving the small-integer range: split x into 16-bit halves.
  defp mul_seed(x) do
    band(1_812_433_253 * band(x, 0xFFFF) + (band(1_812_433_253 * (x >>> 16), 0xFFFF) <<< 16), @mask)
  end

  def new(seed) do
    first = band(seed, @mask)

    {words, _prev} =
      Enum.map_reduce(1..(@n - 1), first, fn i, prev ->
        next = band(mul_seed(bxor(prev, prev >>> 30)) + i, @mask)
        {next, next}
      end)

    %Mt{mt: List.to_tuple([first | words]), index: @n}
  end

  @doc "A generator that continues from a full 624-word state (used to clone one)."
  def from_state(state) when length(state) == @n, do: %Mt{mt: List.to_tuple(state), index: @n}

  @doc "The state words as a list (for display)."
  def state(%Mt{mt: mt}), do: Tuple.to_list(mt)

  defp mix(cur, next, far) do
    y = bor(band(cur, 0x80000000), band(next, 0x7FFFFFFF))
    bxor(bxor(far, y >>> 1), if(band(y, 1) == 1, do: 0x9908B0DF, else: 0))
  end

  defp zip_mix(curs, nexts, fars), do: Enum.zip_with([curs, nexts, fars], fn [c, n, f] -> mix(c, n, f) end)

  @doc """
  The in-place reference loop reads words it already replaced: word i uses new word (i + 397) mod 624
  once i >= 227. Computing the state in index ranges whose sources are already known gives the same
  result: [0, 227) from old words, [227, 454) from the first range, [454, 623) from the second, then 623.
  """
  def twist(%Mt{mt: mt}) do
    old = Tuple.to_list(mt)
    span = @n - @m
    a = zip_mix(Enum.slice(old, 0, span), Enum.slice(old, 1, span), Enum.slice(old, @m, span))
    b = zip_mix(Enum.slice(old, span, span), Enum.slice(old, span + 1, span), a)
    rest = @n - 1 - 2 * span
    c = zip_mix(Enum.slice(old, 2 * span, rest), Enum.slice(old, 2 * span + 1, rest), Enum.take(b, rest))
    last = mix(elem(mt, @n - 1), hd(a), Enum.at(b, @m - 1 - span))
    %Mt{mt: List.to_tuple(a ++ b ++ c ++ [last]), index: 0}
  end

  @doc "Next state word before tempering."
  def raw(%Mt{index: index} = gen) when index >= @n, do: gen |> twist() |> raw()
  def raw(%Mt{mt: mt, index: index} = gen), do: {elem(mt, index), %{gen | index: index + 1}}

  def next(gen) do
    {y, gen} = raw(gen)
    {temper(y), gen}
  end

  @doc "n keystream bytes: each 32-bit output contributes 4 bytes, least significant first."
  def keystream(seed, n), do: keystream_from(new(seed), n, <<>>)

  defp keystream_from(_gen, n, acc) when byte_size(acc) >= n, do: binary_part(acc, 0, n)

  defp keystream_from(gen, n, acc) do
    {y, gen} = next(gen)
    keystream_from(gen, n, <<acc::binary, y::little-32>>)
  end

  def crypt(seed, data), do: :crypto.exor(data, keystream(seed, byte_size(data)))
end
