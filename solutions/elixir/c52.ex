defmodule C52 do
  @moduledoc """
  Challenge 52 — Iterated Hash Function Multicollisions.

  In an iterated hash, n collisions found one after another combine into 2^n colliding messages:
  each position can use either block of its pair. That makes concatenating two hashes far weaker
  than it looks — a pool of collisions for the cheap one soon contains a collision for the other.
  """
  import Bitwise
  import MdHash, only: [block: 1]

  @f_bits 16
  @g_bits 20
  @f_init 0x5EED
  @g_init 0xC0FFE

  # pairs and steps are kept newest first; g_states is g's state after every combination of the pairs.
  defp grow(f, g, h, pairs, steps, g_states) do
    # One more collision in the cheap hash f doubles the pool of colliding messages.
    {{a, b, nxt, tries}, f} = MdHash.collide(f, h, h)
    pairs = [{a, b} | pairs]
    steps = [%{n: length(pairs), state: h, a: a, b: b, next: nxt, tries: tries} | steps]

    # Extend every message in the pool by either block and hash it with g.
    {g_states, g} =
      Enum.flat_map_reduce(g_states, g, fn s, g ->
        {sa, g} = MdHash.compress(g, s, block(a))
        {sb, g} = MdHash.compress(g, s, block(b))
        {[sa, sb], g}
      end)

    # Once the pool is big enough for a birthday collision in g, look for one.
    found = if length(pairs) >= div(@g_bits, 2), do: first_repeat(g_states)

    if found,
      do: {found, f, g, nxt, Enum.reverse(pairs), Enum.reverse(steps)},
      else: grow(f, g, nxt, pairs, steps, g_states)
  end

  # {first index, second index, value} of the first value seen twice, or nil.
  defp first_repeat(values) do
    values
    |> Enum.with_index()
    |> Enum.reduce_while(%{}, fn {s, index}, first ->
      case first do
        %{^s => i} -> {:halt, {i, index, s}}
        _ -> {:cont, Map.put(first, s, index)}
      end
    end)
    |> case do
      %{} -> nil
      found -> found
    end
  end

  defp hex(n, width), do: String.pad_leading(BigMath.hexnum(n), width, "0")

  def solve do
    {{i, j, g_hash}, f, g, h, pairs, steps} =
      grow(MdHash.new(@f_bits), MdHash.new(@g_bits), @f_init, [], [], [@g_init])

    n = length(pairs)
    pairs = List.to_tuple(pairs)

    # Message number `index`: bit k (from the top) picks block a or b of pair k.
    message = fn index ->
      for k <- 0..(n - 1), into: <<>>, do: block(elem(elem(pairs, k), index >>> (n - 1 - k) &&& 1))
    end

    {hex(h, 4) <> hex(g_hash, 5),
     %{
       f_bits: @f_bits,
       g_bits: @g_bits,
       steps: steps,
       pool: 1 <<< n,
       f_calls: f.calls,
       g_calls: g.calls,
       naive_cost: 1 <<< div(@f_bits + @g_bits, 2),
       pick_a: i,
       pick_b: j,
       message_a: Lib.hex(message.(i)),
       message_b: Lib.hex(message.(j)),
       f_hash: h,
       g_hash: g_hash,
       differ: message.(i) != message.(j)
     }}
  end
end
