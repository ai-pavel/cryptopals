defmodule C27 do
  @moduledoc """
  Challenge 27 — Recover the key from CBC with IV=Key.

  If the IV equals the key, the forged message C1 || 0 || C1 decrypts to P'1 and P'3 with
  P'1 XOR P'3 = IV = key. The receiver helpfully returns the garbled plaintext in its error.
  """

  @message "comment1=cooking%20MCs;userdata=hello;comment2=%20like%20a%20pound%20of%20bacon"

  defp key, do: Rng.new(27) |> Rng.bytes(16) |> elem(0)

  @doc "The receiver: :ok, or {:not_ascii, plain}; the error carries the decrypted bytes, as real systems often do."
  def receive_message(key, ct) do
    # The bug: the key doubles as the IV.
    plain = Aes.cbc_decrypt(key, key, ct)
    if for(<<b <- plain>>, b > 127, reduce: false, do: (_ -> true)), do: {:not_ascii, plain}, else: :ok
  end

  defp hex_blocks(data), do: data |> Lib.blocks() |> Enum.map(&Lib.hex/1)

  def solve do
    true_key = key()
    ct = Aes.cbc_encrypt(true_key, true_key, Lib.pkcs7_pad(@message))
    [c0, _c1, _c2 | rest] = Lib.blocks(ct)
    forged = IO.iodata_to_binary([c0, :binary.copy(<<0>>, 16), c0 | rest])

    leaked =
      case receive_message(true_key, forged) do
        {:not_ascii, plain} -> plain
        :ok -> <<>>
      end

    [p0, _p1, p2 | _] = Lib.blocks(leaked)
    key = Lib.xor(p0, p2)

    {Lib.hex(key),
     %{
       cipher: hex_blocks(ct),
       forged: hex_blocks(forged),
       error_plain: hex_blocks(leaked),
       key: Lib.hex(key),
       correct: key == true_key,
       decrypted_with_key:
         Aes.cbc_decrypt(key, key, ct) |> binary_part(0, byte_size(@message)) |> :unicode.characters_to_binary(:latin1)
     }}
  end
end
