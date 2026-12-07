defmodule C12 do
  @moduledoc """
  Challenge 12 — Byte-at-a-time ECB decryption (Simple).

  The oracle returns ECB(attacker input || secret). Shifting the secret so that exactly one unknown
  byte falls at the end of a block lets us find that byte by comparing against all 256 candidates.
  """

  @secret Base.decode64!(
            "Um9sbGluJyBpbiBteSA1LjAKV2l0aCBteSByYWctdG9wIGRvd24gc28gbXkg" <>
              "aGFpciBjYW4gYmxvdwpUaGUgZ2lybGllcyBvbiBzdGFuZGJ5IHdhdmluZyBq" <>
              "dXN0IHRvIHNheSBoaQpEaWQgeW91IHN0b3A/IE5vLCBJIGp1c3QgZHJvdmUg" <>
              "YnkK"
          )

  def secret, do: @secret

  def make_oracle do
    {key, _rng} = Rng.new(12) |> Rng.bytes(16)
    fn data -> Aes.ecb_encrypt(key, Lib.pkcs7_pad(data <> @secret)) end
  end

  defp fill(n), do: String.duplicate("A", n)

  def solve do
    oracle = make_oracle()

    # 1. Block size and secret length: grow the input until the ciphertext gets longer.
    base = byte_size(oracle.(""))

    probe =
      Stream.iterate(1, &(&1 + 1))
      |> Enum.reduce_while([%{n: 0, len: base}], fn n, acc ->
        len = byte_size(oracle.(fill(n)))
        {if(len == base, do: :cont, else: :halt), [%{n: n, len: len} | acc]}
      end)

    [%{n: n, len: grown} | _] = probe
    block_size = grown - base
    secret_len = base - n

    # 2. Confirm ECB: identical input blocks must give identical output blocks.
    is_ecb = Lib.count_repeats(oracle.(fill(3 * block_size))) > 0

    # 3. One byte per oracle call. The call carries a dictionary of all 256 candidate blocks
    #    followed by the padding that puts the unknown byte at the end of a block.
    {steps, recovered} =
      Enum.map_reduce(0..(secret_len - 1)//1, <<>>, fn i, recovered ->
        pad = block_size - 1 - rem(i, block_size)
        # The 15 known bytes before the unknown one.
        tail = binary_part(fill(pad) <> recovered, pad + i, 1 - block_size)
        dictionary = for c <- 0..255, into: <<>>, do: <<tail::binary, c>>
        out = Lib.blocks(oracle.(dictionary <> fill(pad)))
        target = Enum.at(out, 256 + div(i, block_size))
        # Which candidate block equals the target block.
        byte = Enum.find_index(out, &(&1 == target))

        step = %{i: i, pad: pad, block: div(i, block_size), tail: Lib.hex(tail), target: Lib.hex(target), byte: byte}
        {step, <<recovered::binary, byte>>}
      end)

    {Lib.first_line(recovered),
     %{
       probe: Enum.reverse(probe),
       block_size: block_size,
       secret_len: secret_len,
       is_ecb: is_ecb,
       steps: steps,
       recovered: recovered
     }}
  end
end
