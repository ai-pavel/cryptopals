defmodule C03 do
  @moduledoc "Challenge 3 — Single-byte XOR cipher: try all 256 keys and score the text."

  @input "1b37373331363f78151b7f2b783431333d78397828372d363c78373e783a393b3736"

  def solve do
    ct = Lib.unhex(@input)

    candidates =
      for key <- 0..255 do
        text = Lib.xor_single(ct, key)
        %{key: key, score: Lib.score(text), text_hex: Lib.hex(text)}
      end

    # max_by keeps the first maximum, so the smaller key wins a tie.
    best = Enum.max_by(candidates, & &1.score).key
    plaintext = Lib.xor_single(ct, best)

    {plaintext, %{ciphertext: @input, candidates: candidates, best_key: best, plaintext: plaintext}}
  end
end
