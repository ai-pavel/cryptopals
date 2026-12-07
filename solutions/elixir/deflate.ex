defmodule Deflate do
  @moduledoc """
  A small DEFLATE compressor (RFC 1951, one block with fixed Huffman codes), written by hand.

  Every language's standard zlib produces slightly different output, so challenge 51 uses this
  implementation instead: the compressed length is then the same everywhere.
  Its output is a valid raw DEFLATE stream that any inflater can read.
  """
  import Bitwise

  @length_base {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
                131, 163, 195, 227, 258}
  @length_extra {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
  @dist_base {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
              2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577}
  @dist_extra {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}

  # ---- Bit writer: {pending bits, how many, bytes so far} ----

  # Appends `count` bits, least significant first (how DEFLATE packs extra bits).
  defp bits({acc, n, out}, value, count), do: flush({acc ||| value <<< n, n + count, out})

  defp flush({acc, n, out}) when n >= 8, do: flush({acc >>> 8, n - 8, <<out::binary, acc &&& 0xFF>>})
  defp flush(w), do: w

  # Appends a Huffman code, most significant bit first.
  defp code(w, value, count) do
    for i <- (count - 1)..0//-1, reduce: w, do: (w -> bits(w, value >>> i &&& 1, 1))
  end

  defp finish({_acc, 0, out}), do: out
  defp finish({acc, _n, out}), do: <<out::binary, acc &&& 0xFF>>

  # A literal/length symbol in the fixed Huffman code.
  defp symbol(w, sym) when sym < 144, do: code(w, 0x30 + sym, 8)
  defp symbol(w, sym) when sym < 256, do: code(w, 0x190 + sym - 144, 9)
  defp symbol(w, sym) when sym < 280, do: code(w, sym - 256, 7)
  defp symbol(w, sym), do: code(w, 0xC0 + sym - 280, 8)

  # Index of the last entry of `base` that does not exceed value.
  defp find(base, value), do: find(base, value, tuple_size(base) - 1)
  defp find(base, value, i), do: if(elem(base, i) > value, do: find(base, value, i - 1), else: i)

  def compress(data) do
    # Header: last block, fixed Huffman codes. Symbol 256 ends the block.
    w = {0, 0, <<>>} |> bits(1, 1) |> bits(1, 2)
    data |> step(0, byte_size(data), %{}, w) |> symbol(256) |> finish()
  end

  # `seen` maps a 3-byte sequence to the positions where it occurred, newest first.
  defp step(_data, i, n, _seen, w) when i >= n, do: w

  defp step(data, i, n, seen, w) do
    candidates = if i + 3 <= n, do: Map.get(seen, binary_part(data, i, 3), []), else: []
    # Nearest candidates first; a tie keeps the nearer match.
    {best_len, best_dist} =
      Enum.reduce(candidates, {0, 0}, fn j, {bl, bd} ->
        len = match_length(data, j, i, 3, n)
        if len > bl, do: {len, i - j}, else: {bl, bd}
      end)

    {w, step} =
      if best_len > 0 do
        li = find(@length_base, best_len)
        di = find(@dist_base, best_dist)

        w =
          w
          |> symbol(257 + li)
          |> bits(best_len - elem(@length_base, li), elem(@length_extra, li))
          |> code(di, 5)
          |> bits(best_dist - elem(@dist_base, di), elem(@dist_extra, di))

        {w, best_len}
      else
        {symbol(w, :binary.at(data, i)), 1}
      end

    # Index every position we pass.
    seen =
      for k <- i..(i + step - 1), k + 3 <= n, reduce: seen do
        seen -> Map.update(seen, binary_part(data, k, 3), [k], &[k | &1])
      end

    step(data, i + step, n, seen, w)
  end

  defp match_length(data, j, i, len, n) do
    if len < 258 and i + len < n and :binary.at(data, j + len) == :binary.at(data, i + len),
      do: match_length(data, j, i, len + 1, n),
      else: len
  end
end
