defmodule Dh do
  @moduledoc """
  A simulated Diffie–Hellman "echo" protocol, shared by challenges 34 and 35.

  Nothing goes over a network: the parties are maps and the attacker sits between their calls.
  All parties and seal/3 draw from one generator, threaded through by the caller.
  """

  def session_key(s), do: s |> BigMath.to_bytes() |> Hashes.sha1() |> binary_part(0, 16)

  @doc "AES-CBC under the key derived from s, with a fresh IV appended: {packet, rng}."
  def seal(rng, s, message) do
    {iv, rng} = Rng.bytes(rng, 16)
    {Aes.cbc_encrypt(session_key(s), iv, Lib.pkcs7_pad(message)) <> iv, rng}
  end

  @doc "Decrypts a packet; raises ArgumentError if the key is wrong (the padding will be invalid)."
  def open_sealed(s, packet) do
    size = byte_size(packet) - 16
    <<ct::binary-size(^size), iv::binary-16>> = packet
    Lib.pkcs7_unpad!(Aes.cbc_decrypt(session_key(s), iv, ct))
  end

  @doc "Picks a secret exponent: {party, public value, rng}."
  def keygen(rng, p, g) do
    {secret, rng} = BigMath.rand_below(rng, p)
    {%{p: p, secret: secret}, BigMath.pow(g, secret, p), rng}
  end

  @doc "Stores the shared secret s under :s."
  def finish(party, other_public), do: Map.put(party, :s, BigMath.pow(other_public, party.secret, party.p))
end
