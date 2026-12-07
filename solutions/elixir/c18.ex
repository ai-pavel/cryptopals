defmodule C18 do
  @moduledoc "Challenge 18 — Implement CTR, the stream cipher mode."

  @key "YELLOW SUBMARINE"
  @ciphertext Base.decode64!("L77na/nrFsKvynd6HzOoG7GHTLXsTVu9qvY/2syLXzhPweyyMTJULu/6/kXX0KSvoOLSFQ==")

  def solve do
    steps =
      @ciphertext
      |> Lib.blocks()
      |> Enum.with_index()
      |> Enum.map(fn {block, i} ->
        # nonce || block number
        counter = <<0::little-64, i::little-64>>
        stream = binary_part(Aes.encrypt_block(@key, counter), 0, byte_size(block))
        %{counter: Lib.hex(counter), keystream: Lib.hex(stream), ct: Lib.hex(block), pt: Lib.hex(Lib.xor(block, stream))}
      end)

    text = steps |> Enum.map(&Lib.unhex(&1.pt)) |> IO.iodata_to_binary()

    {text,
     %{
       key: @key,
       nonce: 0,
       steps: steps,
       plaintext: text,
       # The library-style helper agrees.
       roundtrip: Aes.ctr(@key, 0, text) == @ciphertext
     }}
  end
end
