defmodule C16 do
  @moduledoc """
  Challenge 16 — CBC bitflipping attacks.

  In CBC, plaintext block i = AES^-1(ciphertext block i) XOR ciphertext block i-1.
  Flipping a bit in ciphertext block i-1 flips the same bit in plaintext block i
  (and scrambles plaintext block i-1, which we do not care about).
  """
  import Bitwise

  @prefix "comment1=cooking%20MCs;userdata="
  @suffix ";comment2=%20like%20a%20pound%20of%20bacon"

  # The server's secrets: {key, iv}, drawn in this order from one generator.
  defp secrets do
    {key, rng} = Rng.new(16) |> Rng.bytes(16)
    {iv, _rng} = Rng.bytes(rng, 16)
    {key, iv}
  end

  def encrypt({key, iv}, userdata) do
    quoted = userdata |> String.replace(";", "%3B") |> String.replace("=", "%3D")
    Aes.cbc_encrypt(key, iv, Lib.pkcs7_pad(@prefix <> quoted <> @suffix))
  end

  def decrypt({key, iv}, ct), do: Aes.cbc_decrypt(key, iv, ct) |> Lib.pkcs7_unpad!()

  def admin?(secrets, ct), do: :binary.match(decrypt(secrets, ct), ";admin=true;") != :nomatch

  defp hex_blocks(data), do: data |> Lib.blocks() |> Enum.map(&Lib.hex/1)

  def solve do
    secrets = secrets()
    # ':' and '<' differ from ';' and '=' in exactly one bit, and they are not quoted.
    userdata = ":admin<true:"
    original = encrypt(secrets, userdata)
    before = decrypt(secrets, original)

    # The user data starts exactly at block 2, so we edit the same offsets in ciphertext block 1.
    target_block = div(byte_size(@prefix), 16)

    {steps, ct} =
      Enum.map_reduce([0, 6, 11], original, fn offset, ct ->
        pos = (target_block - 1) * 16 + offset
        <<head::binary-size(^pos), old, rest::binary>> = ct
        ct = <<head::binary, bxor(old, 1), rest::binary>>
        now = decrypt(secrets, ct)

        step = %{
          block: target_block - 1,
          offset: offset,
          ct_before: old,
          ct_after: bxor(old, 1),
          pt_before: :binary.at(before, target_block * 16 + offset),
          pt_after: :binary.at(now, target_block * 16 + offset),
          cipher: hex_blocks(ct),
          plain: hex_blocks(now)
        }

        {step, ct}
      end)

    admin = admin?(secrets, ct)

    {to_string(admin),
     %{
       userdata: userdata,
       target_block: target_block,
       cipher: hex_blocks(original),
       plain: hex_blocks(before),
       admin_before: admin?(secrets, original),
       steps: steps,
       admin_after: admin
     }}
  end
end
