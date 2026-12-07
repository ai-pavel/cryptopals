defmodule MdHash do
  @moduledoc """
  A deliberately weak Merkle–Damgård hash built from AES, shared by challenges 52–54.

  The state is only a few bits wide, so collisions are cheap enough to find thousands of them.
  Compression: C(h, block) = first bits of AES-128(key = h padded with zeros, block).

  A hash is a struct holding its width and how many times its compression function ran.
  Like Rng, it is threaded through: every function returns {result, hash}.
  """
  import Bitwise

  defstruct [:bits, calls: 0]

  def new(bits), do: %MdHash{bits: bits}

  def compress(%MdHash{bits: bits, calls: calls} = md, h, block) do
    <<out::32, _::binary>> = :crypto.crypto_one_time(:aes_128_ecb, <<h::32, 0::96>>, block, true)
    {out >>> (32 - bits), %{md | calls: calls + 1}}
  end

  @doc "The i-th candidate message block: just the counter as 16 bytes."
  def block(i), do: <<i::128>>

  @doc "Runs whole 16-byte blocks through the compression function, without the final padding."
  def absorb(md, h, data) do
    for <<b::binary-16 <- data>>, reduce: {h, md}, do: ({h, md} -> compress(md, h, b))
  end

  @doc "The padding block carries the message length — the Merkle–Damgård strengthening."
  def finish(md, h, total_len), do: compress(md, h, <<total_len::128>>)

  def digest(md, data, h) do
    {h, md} = absorb(md, h, data)
    finish(md, h, byte_size(data))
  end

  @doc """
  Finds block numbers a, b with C(h1, block(a)) == C(h2, block(b)).

  Returns {{a, b, common output, candidates tried}, hash}. With h1 == h2 it finds two different blocks.
  """
  def collide(md, h1, h2), do: collide(md, h1, h2, 0, %{}, %{})

  defp collide(md, h, h, t, seen, _) do
    {x, md} = compress(md, h, block(t))

    case seen do
      %{^x => a} -> {{a, t, x, t + 1}, md}
      _ -> collide(md, h, h, t + 1, Map.put(seen, x, t), %{})
    end
  end

  defp collide(md, h1, h2, t, seen1, seen2) do
    {x, md} = compress(md, h1, block(t))
    {y, md} = compress(md, h2, block(t))
    seen1 = Map.put_new(seen1, x, t)
    seen2 = Map.put_new(seen2, y, t)

    cond do
      Map.has_key?(seen2, x) -> {{t, seen2[x], x, t + 1}, md}
      Map.has_key?(seen1, y) -> {{seen1[y], t, y, t + 1}, md}
      true -> collide(md, h1, h2, t + 1, seen1, seen2)
    end
  end
end
