defmodule C20 do
  @moduledoc """
  Challenge 20 — Break fixed-nonce CTR statistically.

  Truncate every ciphertext to the shortest length. The result is a repeating-key XOR cipher whose
  key is the keystream, and now every column has a sample from every line.
  """

  def solve do
    {key, _rng} = Rng.new(20) |> Rng.bytes(16)
    plaintexts = Lib.read_base64_lines("data/20.txt")
    ciphertexts = Enum.map(plaintexts, &Aes.ctr(key, 0, &1))
    lengths = Enum.map(ciphertexts, &byte_size/1)

    width = Enum.min(lengths)
    # Known only for scoring the result.
    true_keystream = Aes.ctr(key, 0, :binary.copy(<<0>>, width))

    columns =
      for col <- 0..(width - 1)//1 do
        column = for c <- ciphertexts, into: <<>>, do: <<:binary.at(c, col)>>
        k = Lib.best_column_key(column, col == 0)
        %{col: col, key: k, correct: k == :binary.at(true_keystream, col)}
      end

    keystream = for c <- columns, into: <<>>, do: <<c.key>>
    recovered = Enum.map(ciphertexts, &Lib.xor(&1, keystream))

    {:unicode.characters_to_binary(hd(recovered), :latin1),
     %{
       lines: length(ciphertexts),
       width: width,
       longest: Enum.max(lengths),
       columns: columns,
       recovered: Enum.map(recovered, &Lib.hex/1),
       correct_columns: Enum.count(columns, & &1.correct)
     }}
  end
end
