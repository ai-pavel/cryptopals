defmodule Hashes do
  @moduledoc """
  SHA-1, MD4 and HMAC written from the specifications.

  Both hash functions can be resumed from a given internal state, which is what a
  length-extension attack needs. States are tuples of 32-bit words.
  """
  import Bitwise

  @mask 0xFFFFFFFF
  @sha1_init {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0}
  @md4_init {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476}

  def sha1_init, do: @sha1_init
  def md4_init, do: @md4_init

  defp rotl(x, n), do: band(bor(x <<< n, x >>> (32 - n)), @mask)
  defp bnot32(x), do: bxor(x, @mask)

  @doc "Merkle–Damgård padding for a message of total_len bytes: 0x80, zeros, 64-bit bit length."
  def md_padding(total_len, big_endian) do
    zeros = Integer.mod(55 - total_len, 64)
    bits = total_len * 8
    len = if big_endian, do: <<bits::big-64>>, else: <<bits::little-64>>
    <<0x80, 0::size(zeros * 8), len::binary>>
  end

  # ---- SHA-1 ----

  # The message schedule: 16 words from the block, 64 more from a sliding window of the last 16.
  defp sha1_schedule(window, 0), do: window

  defp sha1_schedule(window, left) do
    w = sha1_expand(window, left)
    window ++ w
  end

  defp sha1_expand(_window, 0), do: []

  defp sha1_expand([w16, _, w14, _, _, _, _, _, w8, _, _, _, _, w3, _, _] = window, left) do
    w = rotl(bxor(bxor(w3, w8), bxor(w14, w16)), 1)
    [w | sha1_expand(tl(window) ++ [w], left - 1)]
  end

  def sha1_compress({h0, h1, h2, h3, h4} = state, block) do
    words = for <<x::big-32 <- block>>, do: x

    {a, b, c, d, e} =
      words
      |> sha1_schedule(64)
      |> Enum.with_index()
      |> Enum.reduce(state, fn {w, i}, {a, b, c, d, e} ->
        {f, k} =
          cond do
            i < 20 -> {bor(band(b, c), band(bnot32(b), d)), 0x5A827999}
            i < 40 -> {bxor(bxor(b, c), d), 0x6ED9EBA1}
            i < 60 -> {bor(bor(band(b, c), band(b, d)), band(c, d)), 0x8F1BBCDC}
            true -> {bxor(bxor(b, c), d), 0xCA62C1D6}
          end

        {band(rotl(a, 5) + f + e + k + w, @mask), a, rotl(b, 30), c, d}
      end)

    {band(h0 + a, @mask), band(h1 + b, @mask), band(h2 + c, @mask), band(h3 + d, @mask), band(h4 + e, @mask)}
  end

  @doc "SHA-1 of data. With state/prior_len it continues a hash that already absorbed prior_len bytes."
  def sha1(data, state \\ @sha1_init, prior_len \\ 0) do
    padded = data <> md_padding(prior_len + byte_size(data), true)
    state = for <<block::binary-64 <- padded>>, reduce: state, do: (acc -> sha1_compress(acc, block))
    for x <- Tuple.to_list(state), into: <<>>, do: <<x::big-32>>
  end

  # ---- MD4 ----

  defp md4_f(1, b, c, d), do: bor(band(b, c), band(bnot32(b), d))
  defp md4_f(2, b, c, d), do: bor(bor(band(b, c), band(b, d)), band(c, d))
  defp md4_f(3, b, c, d), do: bxor(bxor(b, c), d)

  @md4_rounds [
    {1, Enum.to_list(0..15), {3, 7, 11, 19}, 0},
    {2, [0, 4, 8, 12, 1, 5, 9, 13, 2, 6, 10, 14, 3, 7, 11, 15], {3, 5, 9, 13}, 0x5A827999},
    {3, [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15], {3, 9, 11, 15}, 0x6ED9EBA1}
  ]

  def md4_compress({h0, h1, h2, h3} = state, block) do
    x = List.to_tuple(for <<w::little-32 <- block>>, do: w)

    {a, b, c, d} =
      Enum.reduce(@md4_rounds, state, fn {f, order, {s0, s1, s2, s3}, add}, regs ->
        order
        |> Enum.chunk_every(4)
        |> Enum.reduce(regs, fn [k0, k1, k2, k3], {a, b, c, d} ->
          step = fn a, b, c, d, k, s -> rotl(band(a + md4_f(f, b, c, d) + elem(x, k) + add, @mask), s) end
          a = step.(a, b, c, d, k0, s0)
          d = step.(d, a, b, c, k1, s1)
          c = step.(c, d, a, b, k2, s2)
          b = step.(b, c, d, a, k3, s3)
          {a, b, c, d}
        end)
      end)

    {band(h0 + a, @mask), band(h1 + b, @mask), band(h2 + c, @mask), band(h3 + d, @mask)}
  end

  def md4(data, state \\ @md4_init, prior_len \\ 0) do
    padded = data <> md_padding(prior_len + byte_size(data), false)
    state = for <<block::binary-64 <- padded>>, reduce: state, do: (acc -> md4_compress(acc, block))
    for x <- Tuple.to_list(state), into: <<>>, do: <<x::little-32>>
  end

  # ---- HMAC ----

  def hmac_sha1(key, message) do
    key = if byte_size(key) > 64, do: sha1(key), else: key
    key = key <> :binary.copy(<<0>>, 64 - byte_size(key))
    inner = sha1(Lib.xor_single(key, 0x36) <> message)
    sha1(Lib.xor_single(key, 0x5C) <> inner)
  end
end
