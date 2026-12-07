defmodule C05 do
  @moduledoc "Challenge 5 — Implement repeating-key XOR."

  @plaintext "Burning 'em, if you ain't quick and nimble\nI go crazy when I hear a cymbal"
  @key "ICE"

  def solve do
    ct = @plaintext |> Lib.xor_repeat(@key) |> Lib.hex()
    {ct, %{plaintext: @plaintext, key: @key, ciphertext: ct}}
  end
end
