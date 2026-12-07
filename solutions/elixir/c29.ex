defmodule C29 do
  @moduledoc """
  Challenge 29 — Break a SHA-1 keyed MAC using length extension.

  A SHA-1 digest is the hash function's full internal state. Load it back, keep hashing, and you get
  a valid MAC for key || message || padding || extra without ever knowing the key.
  """

  @message "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"
  @extra ";admin=true"

  # The attacker knows neither the key nor its length.
  defp key do
    {len, rng} = Rng.new(29) |> Rng.randint(4, 24)
    rng |> Rng.bytes(len) |> elem(0)
  end

  def verify(key, message, tag), do: Hashes.sha1(key <> message) == tag

  def solve do
    key = key()
    tag = Hashes.sha1(key <> @message)
    # The digest is the internal state a..e.
    registers = for <<x::big-32 <- tag>>, do: x
    state = List.to_tuple(registers)

    steps =
      Enum.reduce_while(0..32, [], fn key_len, acc ->
        # Padding the server's hash already absorbed.
        glue = Hashes.md_padding(key_len + byte_size(@message), true)
        candidate = @message <> glue <> @extra
        new_tag = Hashes.sha1(@extra, state, key_len + byte_size(@message) + byte_size(glue))
        ok = verify(key, candidate, new_tag)
        step = %{key_len: key_len, glue_len: byte_size(glue), tag: Lib.hex(new_tag), valid: ok, forged: {candidate, new_tag}}
        {if(ok, do: :halt, else: :cont), [step | acc]}
      end)

    [last | _] = steps
    {forged_message, forged_tag} = if last.valid, do: last.forged, else: {<<>>, <<>>}

    {Lib.hex(forged_tag),
     %{
       message: @message,
       extra: @extra,
       original_tag: Lib.hex(tag),
       registers: registers,
       steps: steps |> Enum.reverse() |> Enum.map(&Map.delete(&1, :forged)),
       key_len: last.key_len,
       key_len_correct: last.key_len == byte_size(key),
       forged_message: Lib.hex(forged_message),
       forged_tag: Lib.hex(forged_tag),
       accepted: verify(key, forged_message, forged_tag)
     }}
  end
end
