defmodule C19 do
  @moduledoc """
  Challenge 19 — Break fixed-nonce CTR mode using substitutions.

  Every line is encrypted with the same keystream, so byte i of every ciphertext hides the same
  keystream byte. Each column is a single-byte XOR cipher; we guess its key by letter statistics.
  Columns that only a few long lines reach have too little data — that is where guessing by hand
  would have to take over.
  """

  @doc "Returns the guessed keystream and one trace entry per column."
  def attack(ciphertexts, true_keystream) do
    width = ciphertexts |> Enum.map(&byte_size/1) |> Enum.max()

    columns =
      for col <- 0..(width - 1)//1 do
        column = for c <- ciphertexts, byte_size(c) > col, into: <<>>, do: <<:binary.at(c, col)>>
        k = Lib.best_column_key(column, col == 0)
        %{col: col, samples: byte_size(column), key: k, correct: k == :binary.at(true_keystream, col)}
      end

    {for(c <- columns, into: <<>>, do: <<c.key>>), columns}
  end

  def solve do
    {key, _rng} = Rng.new(19) |> Rng.bytes(16)
    plaintexts = Lib.read_base64_lines("data/19.txt")
    ciphertexts = Enum.map(plaintexts, &Aes.ctr(key, 0, &1))
    # Known only for scoring the result.
    longest = plaintexts |> Enum.map(&byte_size/1) |> Enum.max()
    true_keystream = Aes.ctr(key, 0, :binary.copy(<<0>>, longest))

    {keystream, columns} = attack(ciphertexts, true_keystream)
    recovered = Enum.map(ciphertexts, &Lib.xor(&1, keystream))

    {:unicode.characters_to_binary(hd(recovered), :latin1),
     %{
       ciphertexts: Enum.map(ciphertexts, &Lib.hex/1),
       columns: columns,
       recovered: Enum.map(recovered, &Lib.hex/1),
       correct_columns: Enum.count(columns, & &1.correct),
       exact_lines: Enum.zip(recovered, plaintexts) |> Enum.count(fn {r, p} -> r == p end)
     }}
  end
end
