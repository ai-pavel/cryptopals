defmodule Lib do
  @moduledoc "Shared primitives for the cryptopals solutions (Elixir)."
  import Bitwise

  # English letter frequencies in per mille; the space is the most frequent character.
  @freq %{
    ?a => 82, ?b => 15, ?c => 28, ?d => 43, ?e => 127, ?f => 22, ?g => 20, ?h => 61,
    ?i => 70, ?j => 2, ?k => 8, ?l => 40, ?m => 24, ?n => 67, ?o => 75, ?p => 19,
    ?q => 1, ?r => 60, ?s => 63, ?t => 91, ?u => 28, ?v => 10, ?w => 24, ?x => 2,
    ?y => 20, ?z => 1, ?\s => 130
  }
  # Non-printable byte.
  @penalty -200

  # One score per byte value, built at compile time.
  @byte_score (for b <- 0..255 do
                 cond do
                   b in ?A..?Z -> @freq[b + 32]
                   b == ?\n or b in 32..126 -> Map.get(@freq, b, 0)
                   true -> @penalty
                 end
               end)
              |> List.to_tuple()

  def hex(data), do: Base.encode16(data, case: :lower)
  def unhex(text), do: Base.decode16!(text, case: :mixed)

  @doc "Integer measure of how English-like the data is, identical in every language."
  def score(data) do
    for <<b <- data>>, reduce: 0 do
      acc -> acc + elem(@byte_score, b)
    end
  end

  @doc "XOR of two binaries, cut to the shorter one."
  def xor(<<x, a::binary>>, <<y, b::binary>>), do: <<bxor(x, y), xor(a, b)::binary>>
  def xor(_, _), do: <<>>

  def xor_single(data, key), do: for(<<b <- data>>, into: <<>>, do: <<bxor(b, key)>>)

  def xor_repeat(data, key) do
    copies = div(byte_size(data), byte_size(key)) + 1
    xor(data, :binary.copy(key, copies))
  end

  @doc "Best single-byte key: {key, score}. On a tie the smaller key wins."
  def best_single(data) do
    0..255
    |> Enum.map(&{&1, score(xor_single(data, &1))})
    |> Enum.max_by(&elem(&1, 1))
  end

  @doc "Number of differing bits."
  def hamming(a, b) do
    for <<bit::1 <- xor(a, b)>>, reduce: 0 do
      acc -> acc + bit
    end
  end

  @doc "Non-empty lines of a file, trimmed."
  def read_lines(path) do
    path |> File.read!() |> String.split("\n") |> Enum.map(&String.trim/1) |> Enum.reject(&(&1 == ""))
  end

  @doc "A whole file as one base64 blob (line breaks are ignored)."
  def read_base64(path), do: path |> File.read!() |> Base.decode64!(ignore: :whitespace)

  def read_base64_lines(path), do: path |> read_lines() |> Enum.map(&Base.decode64!/1)

  @doc "Appends N bytes of value N so the length becomes a multiple of size (a full block if already aligned)."
  def pkcs7_pad(data, size \\ 16) do
    n = size - rem(byte_size(data), size)
    data <> :binary.copy(<<n>>, n)
  end

  @doc "Strips PKCS#7 padding: {:ok, data} or {:error, :bad_length | :bad_value | :mismatch}."
  def pkcs7_unpad(data, size \\ 16) do
    len = byte_size(data)
    n = if len > 0, do: :binary.last(data), else: 0

    cond do
      len == 0 or rem(len, size) != 0 -> {:error, :bad_length}
      n == 0 or n > size -> {:error, :bad_value}
      binary_part(data, len - n, n) != :binary.copy(<<n>>, n) -> {:error, :mismatch}
      true -> {:ok, binary_part(data, 0, len - n)}
    end
  end

  @doc "Like pkcs7_unpad/2, but raises ArgumentError on malformed padding."
  def pkcs7_unpad!(data, size \\ 16) do
    case pkcs7_unpad(data, size) do
      {:ok, stripped} -> stripped
      {:error, reason} -> raise ArgumentError, Atom.to_string(reason)
    end
  end

  @doc "Cuts a binary into chunks of `size` bytes; the last one may be shorter."
  def blocks(data, size \\ 16)
  def blocks(<<>>, _size), do: []
  def blocks(data, size) when byte_size(data) <= size, do: [data]

  def blocks(data, size) do
    <<block::binary-size(^size), rest::binary>> = data
    [block | blocks(rest, size)]
  end

  @doc "Number of 16-byte blocks that duplicate an earlier block."
  def count_repeats(data) do
    bs = blocks(data)
    length(bs) - length(Enum.uniq(bs))
  end

  @doc "The first line of a text."
  def first_line(text), do: text |> String.split("\n") |> hd()

  # How often each letter starts an English word, in per mille. Used for the first column of a text.
  @first_freq %{
    ?t => 160, ?a => 117, ?o => 76, ?i => 73, ?s => 67, ?w => 55, ?c => 52, ?b => 44, ?p => 43,
    ?h => 42, ?f => 40, ?m => 38, ?d => 32, ?r => 28, ?e => 28, ?l => 24, ?n => 23, ?g => 16,
    ?u => 12, ?k => 9, ?v => 8, ?y => 8, ?j => 5, ?q => 2, ?x => 1, ?z => 1
  }

  # One first-letter score per byte value, built at compile time.
  @first_score (for b <- 0..255 do
                  cond do
                    b in ?A..?Z -> @first_freq[b + 32]
                    b in ?a..?z -> div(@first_freq[b], 2)
                    true -> elem(@byte_score, b)
                  end
                end)
               |> List.to_tuple()

  @doc """
  Score for bytes that each start a line: capital letters, weighted by word-initial frequency.

  XORing with 0x20 swaps the case of every letter, so a column made only of letters has two
  equally good keys under score/1. Expecting capitals at the start of a line breaks the tie.
  """
  def score_first(data) do
    for <<b <- data>>, reduce: 0 do
      acc -> acc + elem(@first_score, b)
    end
  end

  @doc "Best keystream byte for one column of same-keystream ciphertexts. Ties go to the smaller key."
  def best_column_key(column, first) do
    rate = if first, do: &score_first/1, else: &score/1
    Enum.max_by(0..255, &rate.(xor_single(column, &1)))
  end
end

defmodule Aes do
  @moduledoc """
  AES-128 modes written by hand on top of the single-block primitive from :crypto.
  Inputs must be block-aligned; padding is the caller's business.
  """

  def encrypt_block(key, block), do: :crypto.crypto_one_time(:aes_128_ecb, key, block, true)
  def decrypt_block(key, block), do: :crypto.crypto_one_time(:aes_128_ecb, key, block, false)

  def ecb_encrypt(key, data), do: for(<<b::binary-16 <- data>>, into: <<>>, do: encrypt_block(key, b))
  def ecb_decrypt(key, data), do: for(<<b::binary-16 <- data>>, into: <<>>, do: decrypt_block(key, b))

  @doc "CBC: each plaintext block is XORed with the previous ciphertext block before encryption."
  def cbc_encrypt(key, iv, data) do
    {out, _prev} =
      Enum.map_reduce(Lib.blocks(data), iv, fn block, prev ->
        ct = encrypt_block(key, Lib.xor(block, prev))
        {ct, ct}
      end)

    IO.iodata_to_binary(out)
  end

  def cbc_decrypt(key, iv, data) do
    {out, _prev} =
      Enum.map_reduce(Lib.blocks(data), iv, fn block, prev ->
        {Lib.xor(decrypt_block(key, block), prev), block}
      end)

    IO.iodata_to_binary(out)
  end

  @doc """
  CTR: encrypt a running counter and XOR the result with the data. The same call decrypts.

  Counter block = 64-bit little-endian nonce || 64-bit little-endian block number.
  """
  def ctr(_key, _nonce, <<>>), do: <<>>

  def ctr(key, nonce, data) do
    size = byte_size(data)
    counters = for i <- 0..div(size - 1, 16), into: <<>>, do: <<nonce::little-64, i::little-64>>
    stream = ecb_encrypt(key, counters)
    :crypto.exor(data, binary_part(stream, 0, size))
  end
end

defmodule Rng do
  @moduledoc """
  xorshift32: deterministic "randomness", so every language produces the same trace.

  The generator is immutable: every draw returns {value, rng} and the caller threads the new
  state on, in the same order as the reference implementation draws.
  The attacks never look at this state: keys and prefixes stay unknown to the attacking code.
  """
  import Bitwise

  defstruct [:x]

  @mask 0xFFFFFFFF

  def new(seed) do
    case band(bxor(seed, 0x9E3779B9), @mask) do
      0 -> %Rng{x: 1}
      x -> %Rng{x: x}
    end
  end

  def u32(%Rng{x: x}) do
    x = bxor(x, band(x <<< 13, @mask))
    x = bxor(x, x >>> 17)
    x = bxor(x, band(x <<< 5, @mask))
    {x, %Rng{x: x}}
  end

  @doc "Uniform-ish integer in [lo, hi]."
  def randint(rng, lo, hi) do
    {x, rng} = u32(rng)
    {lo + rem(x, hi - lo + 1), rng}
  end

  @doc "The next n pseudo-random bytes."
  def bytes(rng, n, acc \\ <<>>)
  def bytes(rng, 0, acc), do: {acc, rng}

  def bytes(rng, n, acc) do
    {x, rng} = u32(rng)
    bytes(rng, n - 1, <<acc::binary, x >>> 16>>)
  end
end
