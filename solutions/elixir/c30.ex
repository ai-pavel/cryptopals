defmodule C30 do
  @moduledoc """
  Challenge 30 — Break an MD4 keyed MAC using length extension.

  The same attack as challenge 29; only the hash changes. MD4 has four registers and is little-endian.
  """

  @message "comment1=cooking%20MCs;userdata=foo;comment2=%20like%20a%20pound%20of%20bacon"
  @extra ";admin=true"

  defp key do
    {len, rng} = Rng.new(30) |> Rng.randint(4, 24)
    rng |> Rng.bytes(len) |> elem(0)
  end

  def verify(key, message, tag), do: Hashes.md4(key <> message) == tag

  def solve do
    key = key()
    tag = Hashes.md4(key <> @message)
    registers = for <<x::little-32 <- tag>>, do: x
    state = List.to_tuple(registers)

    steps =
      Enum.reduce_while(0..32, [], fn key_len, acc ->
        glue = Hashes.md_padding(key_len + byte_size(@message), false)
        candidate = @message <> glue <> @extra
        new_tag = Hashes.md4(@extra, state, key_len + byte_size(@message) + byte_size(glue))
        ok = verify(key, candidate, new_tag)
        step = %{key_len: key_len, glue_len: byte_size(glue), tag: Lib.hex(new_tag), valid: ok, forged: {candidate, new_tag}}
        {if(ok, do: :halt, else: :cont), [step | acc]}
      end)

    [last | _] = steps
    {forged_message, forged_tag} = if last.valid, do: last.forged, else: {<<>>, <<>>}

    {Lib.hex(forged_tag),
     %{
       test_vector: %{input: "abc", md4: Lib.hex(Hashes.md4("abc")), expected: "a448017aaf21d8525fc10ae87aa6729d"},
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
