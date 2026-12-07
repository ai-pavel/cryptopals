defmodule C25 do
  @moduledoc """
  Challenge 25 — Break "random access read/write" AES CTR.

  An edit API re-encrypts chosen bytes with the same keystream. Writing zeros over the whole
  ciphertext makes it return the keystream itself.
  """

  @nonce 0

  defp key, do: Rng.new(25) |> Rng.bytes(16) |> elem(0)

  @doc "The exposed API: replace plaintext bytes at offset and return the new ciphertext."
  def edit(key, ct, offset, new_text) do
    plain = Aes.ctr(key, @nonce, ct)
    <<head::binary-size(^offset), rest::binary>> = plain
    tail = binary_part(rest, min(byte_size(new_text), byte_size(rest)), max(byte_size(rest) - byte_size(new_text), 0))
    Aes.ctr(key, @nonce, head <> new_text <> tail)
  end

  def solve do
    key = key()
    secret = Aes.ecb_decrypt("YELLOW SUBMARINE", Lib.read_base64("data/25.txt")) |> Lib.pkcs7_unpad!()
    ct = Aes.ctr(key, @nonce, secret)

    # Zeros XOR keystream = keystream.
    keystream = edit(key, ct, 0, :binary.copy(<<0>>, byte_size(ct)))
    recovered = Lib.xor(ct, keystream)
    head = &Lib.hex(binary_part(&1, 0, min(32, byte_size(&1))))

    {Lib.first_line(recovered),
     %{
       length: byte_size(ct),
       ciphertext_head: head.(ct),
       keystream_head: head.(keystream),
       plaintext_head: head.(recovered),
       edits: 1,
       plaintext: recovered,
       correct: recovered == secret
     }}
  end
end
