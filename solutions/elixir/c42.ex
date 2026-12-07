defmodule C42 do
  @moduledoc """
  Challenge 42 — Bleichenbacher's e=3 RSA Attack.

  A sloppy verifier checks that the cubed signature starts with 00 01 FF ... 00 ASN.1 HASH but not
  that the hash sits at the very end. Put the hash near the front, fill the rest with anything, and
  take an ordinary cube root: no private key is involved.
  """
  import BigMath, only: [pow: 3]

  @message "hi mom"
  @asn1_sha1 Base.decode16!("3021300906052B0E03021A05000414")
  # Bytes in a 1024-bit modulus.
  @size 128

  defp block(n), do: n |> BigMath.to_bytes() |> pad_left()
  defp pad_left(bytes), do: :binary.copy(<<0>>, max(@size - byte_size(bytes), 0)) <> bytes

  def sloppy_verify(n, message, signature) do
    expected = @asn1_sha1 <> Hashes.sha1(message)

    with <<0, 1, rest::binary>> <- block(pow(signature, 3, n)),
         <<0xFF, _::binary>> <- rest,
         <<0, tail::binary>> <- skip_ff(rest) do
      # The bug: ignores whatever follows the hash.
      binary_part(tail, 0, min(byte_size(expected), byte_size(tail))) == expected
    else
      _ -> false
    end
  end

  defp skip_ff(<<0xFF, rest::binary>>), do: skip_ff(rest)
  defp skip_ff(rest), do: rest

  def strict_verify(n, message, signature) do
    tail = <<0>> <> @asn1_sha1 <> Hashes.sha1(message)
    block(pow(signature, 3, n)) == <<0, 1>> <> :binary.copy(<<0xFF>>, @size - 2 - byte_size(tail)) <> tail
  end

  def solve do
    {key, _rng} = BigMath.rsa_keygen(Rng.new(42), 512)
    n = key.n
    digest = Hashes.sha1(@message)

    prefix = <<0, 1, 0xFF, 0>> <> @asn1_sha1 <> digest
    target = BigMath.from_bytes(prefix <> :binary.copy(<<0>>, @size - byte_size(prefix)))
    # The next integer up: its cube keeps the prefix intact.
    forged = BigMath.icbrt(target) + 1
    cube = forged * forged * forged

    padded = <<0, 1>> <> :binary.copy(<<0xFF>>, @size - 38) <> <<0>> <> @asn1_sha1 <> digest
    real = pow(BigMath.from_bytes(padded), key.d, n)
    accepted = sloppy_verify(n, @message, forged)

    {to_string(accepted),
     %{
       message: @message,
       digest: Lib.hex(digest),
       prefix: Lib.hex(prefix),
       forged: BigMath.hexnum(forged),
       cubed: Lib.hex(block(cube)),
       garbage_len: @size - byte_size(prefix),
       wraps_modulus: cube >= n,
       sloppy_accepts_forged: accepted,
       strict_accepts_forged: strict_verify(n, @message, forged),
       strict_accepts_real: strict_verify(n, @message, real)
     }}
  end
end
