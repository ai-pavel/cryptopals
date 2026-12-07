defmodule C28 do
  @moduledoc "Challenge 28 — Implement a SHA-1 keyed MAC: SHA1(key || message)."

  @message "transfer 100 coins to alice"

  defp key, do: Rng.new(28) |> Rng.bytes(16) |> elem(0)

  def mac(key, message), do: Hashes.sha1(key <> message)

  def verify(key, message, tag), do: mac(key, message) == tag

  def solve do
    key = key()
    tag = mac(key, @message)
    tampered = String.replace(@message, "100", "900")
    # Without the key the best an outsider can do is hash the message alone.
    outsider = Hashes.sha1(tampered)

    checks = [
      %{case: "original", message: @message, tag: Lib.hex(tag), valid: verify(key, @message, tag)},
      %{case: "tampered_message", message: tampered, tag: Lib.hex(tag), valid: verify(key, tampered, tag)},
      %{case: "tag_without_key", message: tampered, tag: Lib.hex(outsider), valid: verify(key, tampered, outsider)}
    ]

    {Lib.hex(tag),
     %{
       test_vector: %{input: "abc", sha1: Lib.hex(Hashes.sha1("abc")), expected: "a9993e364706816aba3e25717850c26c9cd0d89d"},
       key_len: byte_size(key),
       checks: checks
     }}
  end
end
