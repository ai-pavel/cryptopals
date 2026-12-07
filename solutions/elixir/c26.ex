defmodule C26 do
  @moduledoc """
  Challenge 26 — CTR bitflipping.

  In CTR, ciphertext = plaintext XOR keystream, so flipping a ciphertext bit flips exactly the same
  plaintext bit — and, unlike CBC, nothing else is damaged.
  """
  import Bitwise

  @prefix "comment1=cooking%20MCs;userdata="
  @suffix ";comment2=%20like%20a%20pound%20of%20bacon"
  @nonce 0

  defp key, do: Rng.new(26) |> Rng.bytes(16) |> elem(0)

  def encrypt(key, userdata) do
    quoted = userdata |> String.replace(";", "%3B") |> String.replace("=", "%3D")
    Aes.ctr(key, @nonce, @prefix <> quoted <> @suffix)
  end

  def decrypt(key, ct), do: Aes.ctr(key, @nonce, ct)

  def admin?(key, ct), do: :binary.match(decrypt(key, ct), ";admin=true;") != :nomatch

  def solve do
    key = key()
    # One bit away from ";admin=true;" and not quoted.
    userdata = ":admin<true:"
    original = encrypt(key, userdata)
    plain = decrypt(key, original)

    {steps, ct} =
      Enum.map_reduce([0, 6, 11], original, fn offset, ct ->
        # Our data sits right after the known prefix.
        pos = byte_size(@prefix) + offset
        <<head::binary-size(^pos), old, rest::binary>> = ct
        ct = <<head::binary, bxor(old, 1), rest::binary>>
        now = decrypt(key, ct)

        step = %{
          pos: pos,
          offset: offset,
          ct_before: old,
          ct_after: bxor(old, 1),
          pt_before: :binary.at(plain, pos),
          pt_after: :binary.at(now, pos),
          plain: Lib.hex(now)
        }

        {step, ct}
      end)

    admin = admin?(key, ct)

    {to_string(admin),
     %{
       userdata: userdata,
       start: byte_size(@prefix),
       cipher: Lib.hex(original),
       plain: Lib.hex(plain),
       admin_before: admin?(key, original),
       steps: steps,
       cipher_after: Lib.hex(ct),
       admin_after: admin
     }}
  end
end
