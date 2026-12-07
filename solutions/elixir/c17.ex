defmodule C17 do
  @moduledoc """
  Challenge 17 — The CBC padding oracle.

  The server only says whether the padding of a decrypted message is valid. That single bit is
  enough to decrypt any block: we tamper with the previous block until the padding comes out valid.
  """
  import Bitwise

  # The server's key, then (in encrypt_one/1) the line choice and the IV, all from one generator.
  defp server do
    {key, rng} = Rng.new(17) |> Rng.bytes(16)
    {key, rng}
  end

  def encrypt_one({key, rng}) do
    lines = Lib.read_base64_lines("data/17.txt")
    {pick, rng} = Rng.randint(rng, 0, length(lines) - 1)
    {iv, _rng} = Rng.bytes(rng, 16)
    {iv, Aes.cbc_encrypt(key, iv, Lib.pkcs7_pad(Enum.at(lines, pick))), pick}
  end

  @doc "The oracle: everything the attacker ever learns."
  def padding_ok?(key, iv, ct), do: match?({:ok, _}, Lib.pkcs7_unpad(Aes.cbc_decrypt(key, iv, ct)))

  # Searches byte `pos` of the forged IV: {guess, tries}.
  defp search(oracle, pos, suffix) do
    prefix = :binary.copy(<<0>>, pos)

    result =
      Enum.reduce_while(0..255, 0, fn guess, tries ->
        tries = tries + 1

        cond do
          not oracle.(<<prefix::binary, guess, suffix::binary>>) ->
            {:cont, tries}

          pos == 15 ->
            # "...02 02" would also pass. Changing byte 14 breaks that but keeps "...01".
            <<head::binary-14, b14, _::binary>> = prefix
            still_ok = oracle.(<<head::binary, bxor(b14, 0xFF), guess>>)
            if still_ok, do: {:halt, {guess, tries + 1}}, else: {:cont, tries + 1}

          true ->
            {:halt, {guess, tries}}
        end
      end)

    case result do
      {guess, tries} -> {guess, tries}
      tries -> {255, tries}
    end
  end

  def solve do
    {key, _} = srv = server()
    {iv, ct, pick} = encrypt_one(srv)
    cblocks = Lib.blocks(ct)
    chain = [iv | cblocks]

    {per_block, {plain, queries}} =
      Enum.zip(chain, cblocks)
      |> Enum.with_index()
      |> Enum.map_reduce({[], 0}, fn {{prev, target}, b}, {plain, queries} ->
        oracle = fn forged -> padding_ok?(key, forged, target) end

        # inter = AES^-1(target): what the cipher outputs before the CBC XOR.
        {steps, {inter, queries}} =
          Enum.map_reduce(15..0//-1, {List.to_tuple(List.duplicate(0, 16)), queries}, fn pos, {inter, queries} ->
            pad = 16 - pos
            # Bytes after pos are forced to decrypt to `pad`; byte pos is the one we search.
            suffix = for j <- (pos + 1)..15//1, into: <<>>, do: <<bxor(elem(inter, j), pad)>>
            {guess, tries} = search(oracle, pos, suffix)
            value = bxor(guess, pad)
            p = :binary.at(prev, pos)

            step = %{block: b, pos: pos, pad: pad, guess: guess, tries: tries, inter: value, prev: p, byte: bxor(value, p)}
            {step, {put_elem(inter, pos, value), queries + tries}}
          end)

        block = Lib.xor(:binary.list_to_bin(Tuple.to_list(inter)), prev)
        {steps, {[block | plain], queries}}
      end)

    padded = plain |> Enum.reverse() |> IO.iodata_to_binary()
    text = Lib.pkcs7_unpad!(padded)

    {text,
     %{
       picked: pick,
       iv: Lib.hex(iv),
       blocks: Enum.map(cblocks, &Lib.hex/1),
       steps: List.flatten(per_block),
       queries: queries,
       padded: Lib.hex(padded),
       plaintext: text
     }}
  end
end
