defmodule C06 do
  @moduledoc """
  Challenge 6 — Break repeating-key XOR (Vigenère).

  1. Key length: the minimum normalised Hamming distance between neighbouring blocks.
  2. Each column is a single-byte XOR and is broken as in challenge 3.
  """

  @doc "Average Hamming distance per byte, multiplied by 1000 (an integer)."
  def keysize_distance(ct, size) do
    full = for <<block::binary-size(^size) <- ct>>, do: block

    total =
      full
      |> Enum.zip(tl(full))
      |> Enum.sum_by(fn {a, b} -> Lib.hamming(a, b) end)

    div(total * 1000, (length(full) - 1) * size)
  end

  # Every size-th byte of the ciphertext, starting at pos.
  defp column(ct, pos, size) do
    ct |> :binary.bin_to_list() |> Enum.drop(pos) |> Enum.take_every(size) |> :binary.list_to_bin()
  end

  def solve do
    ct = Lib.read_base64("data/6.txt")

    keysizes = for size <- 2..40, do: %{size: size, distance: keysize_distance(ct, size)}
    size = Enum.min_by(keysizes, &{&1.distance, &1.size}).size

    key_bytes =
      for pos <- 0..(size - 1) do
        {key, score} = ct |> column(pos, size) |> Lib.best_single()
        %{pos: pos, key: key, score: score}
      end

    key = for %{key: k} <- key_bytes, into: <<>>, do: <<k>>

    {key,
     %{
       hamming_test: Lib.hamming("this is a test", "wokka wokka!!!"),
       ciphertext: Lib.hex(ct),
       keysizes: keysizes,
       keysize: size,
       key_bytes: key_bytes,
       key: key,
       plaintext: Lib.xor_repeat(ct, key)
     }}
  end
end
