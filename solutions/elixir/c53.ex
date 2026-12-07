defmodule C53 do
  @moduledoc """
  Challenge 53 — Kelsey and Schneier's Expandable Messages.

  A long message passes through many intermediate hash states. Hitting any one of them is far
  easier than hitting the final hash. The length in the padding would give the trick away, so we
  first build an "expandable message": a prefix that can be made any length without changing its hash.
  """
  import Bitwise
  import MdHash, only: [block: 1]

  @bits 16
  @init 0x5EED
  @k 8

  # The first t whose block leads from h into one of the states in `where`.
  defp bridge(md, h, where, t) do
    {s, md} = MdHash.compress(md, h, block(t))
    if Map.has_key?(where, s), do: {t, md}, else: bridge(md, h, where, t + 1)
  end

  def solve do
    md = MdHash.new(@bits)
    # 2^K blocks.
    {original, _rng} = Rng.new(53) |> Rng.bytes(16 <<< @k)
    {target, md} = MdHash.digest(md, original, @init)

    # 1. Expandable message: K pairs (one block) vs (2^i dummy blocks + one block), same output state.
    dummy = block(0)

    {pairs, {h, md}} =
      Enum.map_reduce((@k - 1)..0//-1, {@init, md}, fn i, {h, md} ->
        {long_start, md} = MdHash.absorb(md, h, :binary.copy(dummy, 1 <<< i))
        {{a, b, nxt, tries}, md} = MdHash.collide(md, h, long_start)
        {%{extra: 1 <<< i, short: a, long_last: b, state: nxt, tries: tries}, {nxt, md}}
      end)

    # 2. Every intermediate state of the original, by the number of blocks consumed.
    {where, _s, md} =
      for {b, i} <- Enum.with_index(Lib.blocks(original)), reduce: {%{}, @init, md} do
        {where, s, md} ->
          {s, md} = MdHash.compress(md, s, b)
          # The prefix needs at least K blocks plus the bridge.
          where = if i + 1 > @k, do: Map.put_new(where, s, i + 1), else: where
          {where, s, md}
      end

    # 3. A bridge block from the expandable message's end into one of those states.
    {t, md} = bridge(md, h, where, 0)
    {s, md} = MdHash.compress(md, h, block(t))
    index = where[s]

    # 4. Stretch the prefix to exactly index - 1 blocks, then bridge, then the original's tail.
    extra = index - 1 - @k
    chosen = for p <- pairs, do: (extra &&& p.extra) != 0

    prefix =
      for {p, long?} <- Enum.zip(pairs, chosen), into: <<>> do
        if long?, do: :binary.copy(dummy, p.extra) <> block(p.long_last), else: block(p.short)
      end

    forged = prefix <> block(t) <> binary_part(original, 16 * index, byte_size(original) - 16 * index)
    {forged_hash, md} = MdHash.digest(md, forged, @init)

    {String.pad_leading(BigMath.hexnum(forged_hash), 4, "0"),
     %{
       bits: @bits,
       blocks: 1 <<< @k,
       pairs: pairs,
       bridge: %{block: t, tries: t + 1, index: index},
       chosen: chosen,
       prefix_blocks: div(byte_size(prefix), 16),
       target: target,
       forged_hash: forged_hash,
       same_length: byte_size(forged) == byte_size(original),
       differ: forged != original,
       match: forged_hash == target,
       calls: md.calls,
       brute_force_cost: 1 <<< @bits
     }}
  end
end
