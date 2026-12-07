defmodule C07 do
  @moduledoc "Challenge 7 — AES in ECB mode: every block is decrypted independently."

  @key "YELLOW SUBMARINE"

  def solve do
    ct = Lib.read_base64("data/7.txt")
    padded = Aes.ecb_decrypt(@key, ct)
    # Strip PKCS#7.
    plaintext = binary_part(padded, 0, byte_size(padded) - :binary.last(padded))

    blocks =
      for {c, p} <- Enum.zip(Lib.blocks(ct), Lib.blocks(padded)) do
        %{ciphertext: Lib.hex(c), plaintext: Lib.hex(p)}
      end

    {Lib.first_line(plaintext), %{key: @key, blocks: blocks, plaintext: plaintext}}
  end
end
