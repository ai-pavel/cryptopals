defmodule C50 do
  @moduledoc """
  Challenge 50 — Hashing with CBC-MAC.

  With a public key, CBC-MAC is not a hash: anyone can run the chain forwards and backwards.
  We write the new script, then add one "glue" block that steers the chain back into the state
  the original script starts from, and append the original script after it.
  """

  @key "YELLOW SUBMARINE"
  @original "alert('MZA who was that?');\n"
  @target "296b8d7cb78a243dda4d0a61d33bbdd1"
  @payload "alert('Ayo, the Wu is back!');//"
  # LF, CR and the lead byte of U+2028/U+2029 would end the comment.
  @line_breakers [0x0A, 0x0D, 0xE2]

  defp last_block(data), do: binary_part(data, byte_size(data) - 16, 16)

  def cbc_mac(message), do: last_block(Aes.cbc_encrypt(@key, <<0::128>>, Lib.pkcs7_pad(message)))

  # The glue block lands inside a // comment, so it must not contain a line break.
  # Vary a counter in the comment until it does not: {prefix, glue, tries}.
  defp find_glue(tries) do
    # Exactly three blocks.
    prefix = @payload <> String.pad_leading(Integer.to_string(tries), 16, "0")
    # The CBC state after the new script.
    state = last_block(Aes.cbc_encrypt(@key, <<0::128>>, prefix))
    glue = Lib.xor(state, @original)

    if Enum.any?(@line_breakers, &(:binary.match(glue, <<&1>>) != :nomatch)),
      do: find_glue(tries + 1),
      else: {prefix, glue, tries + 1}
  end

  def solve do
    {prefix, glue, tries} = find_glue(0)
    <<_::binary-16, rest::binary>> = @original
    forged = prefix <> glue <> rest
    mac = Lib.hex(cbc_mac(forged))

    {mac,
     %{
       original: @original,
       original_mac: Lib.hex(cbc_mac(@original)),
       target: @target,
       tries: tries,
       forged_blocks: Enum.map(Lib.blocks(forged), &Lib.hex/1),
       glue_block: div(byte_size(prefix), 16),
       forged_mac: mac,
       match: mac == @target
     }}
  end
end
