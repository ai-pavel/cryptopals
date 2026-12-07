defmodule C54 do
  @moduledoc """
  Challenge 54 — Kelsey and Kohno's Nostradamus Attack.

  Commit to a hash before the event, produce a matching "prediction" afterwards. The trick is a
  funnel (a diamond structure) of precomputed collisions: 2^k starting states that all lead to one
  final state. Any message whose state can be steered into one of the 2^k leaves fits the commitment.
  """
  import Bitwise
  import MdHash, only: [block: 1]

  @bits 16
  @init 0x5EED
  @k 5
  @message_blocks 4
  @result "Final score: Boston 5, New York 3. I knew it all along."

  # 2^K distinct pseudo-random states, in the order drawn.
  defp leaves(_rng, acc) when length(acc) == 1 <<< @k, do: Enum.reverse(acc)

  defp leaves(rng, acc) do
    {s, rng} = Rng.randint(rng, 0, (1 <<< @bits) - 1)
    leaves(rng, if(s in acc, do: acc, else: [s | acc]))
  end

  # Collides the states pairwise, level by level, down to a single root: {levels, root, hash}.
  defp funnel(md, [root], levels), do: {Enum.reverse(levels), root, md}

  defp funnel(md, states, levels) do
    {pairs, md} =
      states
      |> Enum.chunk_every(2)
      |> Enum.map_reduce(md, fn [s1, s2], md ->
        {{a, b, out, _tries}, md} = MdHash.collide(md, s1, s2)
        {{[%{state: s1, block: a}, %{state: s2, block: b}], out}, md}
      end)

    funnel(md, Enum.map(pairs, &elem(&1, 1)), [Enum.flat_map(pairs, &elem(&1, 0)) | levels])
  end

  # The first t whose block leads from h into one of the leaves.
  defp glue(md, h, leaf_index, t) do
    {s, md} = MdHash.compress(md, h, block(t))
    if Map.has_key?(leaf_index, s), do: {t, md}, else: glue(md, h, leaf_index, t + 1)
  end

  def solve do
    md = MdHash.new(@bits)

    # 1. Before the event: 2^K distinct leaf states, collided pairwise level by level.
    leaves = leaves(Rng.new(54), [])
    {levels, root, md} = funnel(md, leaves, [])
    # Message + glue block + K blocks down the funnel.
    total_len = 16 * (@message_blocks + 1 + @k)
    {commitment, md} = MdHash.finish(md, root, total_len)
    build_calls = md.calls

    # 2. After the event: write the real result, then find a glue block into any leaf.
    message = String.pad_trailing(@result, 16 * @message_blocks)
    {h, md} = MdHash.absorb(md, @init, message)
    leaf_index = leaves |> Enum.with_index() |> Map.new()
    {t, md} = glue(md, h, leaf_index, 0)
    {s, md} = MdHash.compress(md, h, block(t))
    leaf = leaf_index[s]

    # 3. Follow the funnel from that leaf to the root.
    path = for i <- 0..(@k - 1), do: leaf >>> i
    suffix = for {nodes, pos} <- Enum.zip(levels, path), into: <<>>, do: block(Enum.at(nodes, pos).block)
    forged = message <> block(t) <> suffix
    {final, _md} = MdHash.digest(md, forged, @init)

    {String.pad_leading(BigMath.hexnum(commitment), 4, "0"),
     %{
       bits: @bits,
       k: @k,
       levels: levels,
       root: root,
       commitment: commitment,
       build_calls: build_calls,
       message: message,
       glue: %{block: t, tries: t + 1, leaf: leaf},
       path: path,
       forged_blocks: div(byte_size(forged), 16),
       final: final,
       match: final == commitment and byte_size(forged) == total_len,
       expected_glue_cost: 1 <<< (@bits - @k)
     }}
  end
end
