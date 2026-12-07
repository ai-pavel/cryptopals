defmodule C55 do
  @moduledoc """
  Challenge 55 — MD4 Collisions (Wang's attack).

  Wang et al. found a pair of message differences that cancel out inside MD4, provided the
  intermediate values satisfy a list of single-bit conditions. All first-round conditions can be
  forced by adjusting message words; the rest must hold by chance, so we try many messages.
  """
  import Bitwise

  # Where the search starts. The offset was picked in advance so that the run is short; see @typical_trials.
  @base 2_792_404
  @typical_trials 1 <<< 22

  @mask 0xFFFFFFFF
  @shifts {3, 7, 11, 19}
  # First-round conditions, in the paper's notation (bits counted from 1). For each of the sixteen
  # steps a1, d1, c1, b1, a2, ...: bits that must be 0, bits that must be 1, and bits that must
  # equal the same bit of the previous step's value.
  @round1 [
    {[], [], [7]},                                    # a1
    {[7], [], [8, 11]},                               # d1
    {[11], [7, 8], [26]},                             # c1
    {[8, 11, 26], [7], []},                           # b1
    {[26], [8, 11], [14]},                            # a2
    {[14], [26], [19, 20, 21, 22]},                   # d2
    {[14, 19, 20, 22], [21], [13, 15]},               # c2
    {[15, 19, 20, 21, 22], [13, 14], [17]},           # b2
    {[17, 19, 20, 21], [13, 14, 15, 22], [23, 26]},   # a3
    {[17, 20, 23], [13, 14, 15, 21, 22, 26], [30]},   # d3
    {[20, 21, 22, 23, 26], [17, 30], [32]},           # c3
    {[20, 30, 32], [21, 22, 26], [23]},               # b3
    {[23, 26, 32], [30], [27, 29]},                   # a4
    {[23, 26, 30], [27, 29, 32], []},                 # d4
    {[27, 29, 30], [23, 26], [19]},                   # c4
    {[19, 30], [26, 27, 29], []}                      # b4
  ]
  # The same conditions as bit masks, one {zeros, ones, equal} per step.
  @round1_masks (for {zeros, ones, equal} <- @round1 do
                   {zeros, ones, equal}
                   |> Tuple.to_list()
                   |> Enum.map(fn bits -> Enum.reduce(bits, 0, &(&2 ||| 1 <<< (&1 - 1))) end)
                   |> List.to_tuple()
                 end)
  # Conditions on a5, the first step of round two: {bit, required value or nil for "equal to c4"}.
  @a5 [{19, nil}, {26, 1}, {27, 0}, {29, 1}, {32, 1}]

  defp rotl(x, n), do: band(x <<< n ||| x >>> (32 - n), @mask)
  defp rotr(x, n), do: band(x >>> n ||| x <<< (32 - n), @mask)
  defp f(x, y, z), do: (x &&& y) ||| (bxor(x, @mask) &&& z)
  defp g(x, y, z), do: (x &&& y) ||| (x &&& z) ||| (y &&& z)
  defp bit(x, n), do: x >>> (n - 1) &&& 1
  defp popcount(x), do: for(<<b::1 <- <<x::32>> >>, reduce: 0, do: (acc -> acc + b))

  @doc """
  Adjusts the message so every first-round condition and the a5 conditions hold.

  Returns the new message words (a tuple) and how many first-round conditions had to be corrected.
  """
  def massage(m) do
    {a0, b0, c0, d0} = Hashes.md4_init()

    # q is the chain in step order, newest first: it starts as b0, c0, d0, a0.
    {m, q, fixed} =
      @round1_masks
      |> Enum.with_index()
      |> Enum.reduce({m, [b0, c0, d0, a0], 0}, fn {{zeros, ones, equal}, i}, {m, q, fixed} ->
        [b, c, d, a | _] = q
        s = elem(@shifts, rem(i, 4))
        value = rotl(band(a + f(b, c, d) + elem(m, i), @mask), s)
        want = band(band(value, bnot(zeros)) ||| ones, bnot(equal)) ||| (b &&& equal)
        # The word that produces `want`.
        word = band(rotr(want, s) - a - f(b, c, d), @mask)
        {put_elem(m, i, word), [want | q], fixed + popcount(bxor(value, want))}
      end)

    q = q |> Enum.reverse() |> List.to_tuple()
    [q0, q1, q2, q3, a1, d1, c1, b1, a2] = for i <- 0..8, do: elem(q, i)
    [a4, d4, c4, b4] = for i <- 16..19, do: elem(q, i)

    # a5 = (a4 + G(b4, c4, d4) + m0 + K) <<< 3. Flipping bit j of a1 changes m0 by 2^(j-3), which flips
    # bit j of a5; m1..m4 are then recomputed so that d1, c1, b1, a2 keep their values.
    {m, _a1} =
      Enum.reduce(@a5, {m, a1}, fn {n, required}, {m, a1} ->
        a5 = rotl(band(a4 + g(b4, c4, d4) + elem(m, 0) + 0x5A827999, @mask), 3)

        if bit(a5, n) == (required || bit(c4, n)) do
          {m, a1}
        else
          a1 = bxor(a1, 1 <<< (n - 1))

          m =
            m
            |> put_elem(0, band(rotr(a1, 3) - q0 - f(q3, q2, q1), @mask))
            |> put_elem(1, band(rotr(d1, 7) - q1 - f(a1, q3, q2), @mask))
            |> put_elem(2, band(rotr(c1, 11) - q2 - f(d1, a1, q3), @mask))
            |> put_elem(3, band(rotr(b1, 19) - q3 - f(c1, d1, a1), @mask))
            |> put_elem(4, band(rotr(a2, 3) - a1 - f(b1, c1, d1), @mask))

          {m, a1}
        end
      end)

    {m, fixed}
  end

  @doc "Wang's difference: three words change, by 2^31, 2^31 - 2^28 and -2^16."
  def sister(m) do
    m
    |> put_elem(1, band(elem(m, 1) + (1 <<< 31), @mask))
    |> put_elem(2, band(elem(m, 2) + (1 <<< 31) - (1 <<< 28), @mask))
    |> put_elem(12, band(elem(m, 12) - (1 <<< 16), @mask))
  end

  defp pack(m), do: for(w <- Tuple.to_list(m), into: <<>>, do: <<w::little-32>>)

  @doc "Trial number t: a pseudo-random block, massaged; returns the pair if it collides, else nil."
  def attempt(t) do
    {words, _rng} = Enum.map_reduce(1..16, Rng.new(@base + t), fn _, rng -> Rng.u32(rng) end)
    {m, fixed} = massage(List.to_tuple(words))
    m2 = sister(m)
    init = Hashes.md4_init()
    if Hashes.md4_compress(init, pack(m)) == Hashes.md4_compress(init, pack(m2)), do: {m, m2, fixed}
  end

  defp search(t), do: if(hit = attempt(t), do: {t, hit}, else: search(t + 1))

  def solve do
    {t, {m, m2, fixed}} = search(0)
    {block_a, block_b} = {pack(m), pack(m2)}
    {hash_a, hash_b} = {Hashes.md4(block_a), Hashes.md4(block_b)}
    {words_a, words_b} = {Tuple.to_list(m), Tuple.to_list(m2)}

    {Lib.hex(hash_a),
     %{
       trials: t + 1,
       typical_trials: @typical_trials,
       conditions_round1: @round1 |> Enum.map(fn {z, o, e} -> length(z) + length(o) + length(e) end) |> Enum.sum(),
       conditions_fixed: fixed,
       message_a: Lib.hex(block_a),
       message_b: Lib.hex(block_b),
       words_a: words_a,
       words_b: words_b,
       differing_words: for({{a, b}, i} <- Enum.with_index(Enum.zip(words_a, words_b)), a != b, do: i),
       hash_a: Lib.hex(hash_a),
       hash_b: Lib.hex(hash_b),
       collision: block_a != block_b and hash_a == hash_b
     }}
  end
end
