defmodule C10 do
  @moduledoc "Challenge 10 — Implement CBC mode on top of the single-block AES primitive."

  @key "YELLOW SUBMARINE"
  @iv <<0::128>>

  def solve do
    ct = Lib.read_base64("data/10.txt")

    {steps, _prev} =
      Enum.map_reduce(Lib.blocks(ct), @iv, fn block, prev ->
        # AES^-1 of the ciphertext block, then XOR with the previous ciphertext block.
        dec = Aes.decrypt_block(@key, block)
        pt = Lib.xor(dec, prev)
        {%{ct: Lib.hex(block), dec: Lib.hex(dec), prev: Lib.hex(prev), pt: Lib.hex(pt)}, block}
      end)

    padded = for %{pt: pt} <- steps, into: <<>>, do: Lib.unhex(pt)
    plaintext = Lib.pkcs7_unpad!(padded)

    {Lib.first_line(plaintext),
     %{
       key: @key,
       iv: Lib.hex(@iv),
       steps: steps,
       plaintext: plaintext,
       # Encrypting again gives the file back.
       roundtrip: Aes.cbc_encrypt(@key, @iv, padded) == ct
     }}
  end
end
