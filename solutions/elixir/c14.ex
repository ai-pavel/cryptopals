defmodule C14 do
  @moduledoc """
  Challenge 14 — Byte-at-a-time ECB decryption (Harder).

  Same as challenge 12, but the oracle puts a random prefix of unknown length before our input.
  We first find how many bytes align our input to a block boundary, then attack as before.
  """

  @block 16

  @doc "Returns the oracle and, for checking only, the true prefix length."
  def make_oracle do
    {key, rng} = Rng.new(14) |> Rng.bytes(16)
    {prefix_len, rng} = Rng.randint(rng, 5, 40)
    {prefix, _rng} = Rng.bytes(rng, prefix_len)
    {fn data -> Aes.ecb_encrypt(key, Lib.pkcs7_pad(prefix <> data <> C12.secret())) end, prefix_len}
  end

  @doc "Index of the first block that equals the next one, or -1."
  def first_double(ct) do
    bs = Lib.blocks(ct)
    Enum.zip(bs, Enum.drop(bs, 1)) |> Enum.find_index(fn {a, b} -> a == b end) || -1
  end

  defp fill(n), do: String.duplicate("A", n)

  def solve do
    {oracle, true_prefix_len} = make_oracle()

    # 1. Stimulus and response: send 32, 33, ... identical bytes until two equal blocks appear.
    #    The extra bytes beyond 32 are exactly what completes the prefix's last block.
    probe =
      Enum.reduce_while((2 * @block)..(3 * @block - 1), [], fn n, acc ->
        start = first_double(oracle.(fill(n)))
        {if(start >= 0, do: :halt, else: :cont), [%{n: n, double: start} | acc]}
      end)

    [%{n: n, double: start} | _] = probe
    # Bytes needed to finish the prefix's last block.
    align = n - 2 * @block
    prefix_len = start * @block - align

    # 2. Secret length, as in challenge 12 but behind the aligned prefix.
    base = byte_size(oracle.(fill(align)))
    k = Stream.iterate(1, &(&1 + 1)) |> Enum.find(&(byte_size(oracle.(fill(align + &1))) != base))
    secret_len = base - start * @block - k

    # 3. The challenge 12 attack, with every block index shifted by `start`.
    {steps, recovered} =
      Enum.map_reduce(0..(secret_len - 1)//1, <<>>, fn i, recovered ->
        pad = @block - 1 - rem(i, @block)
        tail = binary_part(fill(pad) <> recovered, pad + i, 1 - @block)
        dictionary = for c <- 0..255, into: <<>>, do: <<tail::binary, c>>
        out = oracle.(fill(align) <> dictionary <> fill(pad)) |> Lib.blocks() |> Enum.drop(start)
        target = Enum.at(out, 256 + div(i, @block))
        byte = Enum.find_index(out, &(&1 == target))

        step = %{i: i, pad: pad, block: div(i, @block), tail: Lib.hex(tail), target: Lib.hex(target), byte: byte}
        {step, <<recovered::binary, byte>>}
      end)

    {Lib.first_line(recovered),
     %{
       probe: Enum.reverse(probe),
       align: align,
       start_block: start,
       prefix_len: prefix_len,
       prefix_len_correct: prefix_len == true_prefix_len,
       secret_len: secret_len,
       steps: steps,
       recovered: recovered
     }}
  end
end
