defmodule Bb98 do
  @moduledoc "Bleichenbacher's 1998 padding-oracle attack on RSA PKCS#1 v1.5, shared by challenges 47 and 48."
  import Bitwise
  import BigMath, only: [ceil_div: 2, pow: 3]

  @doc "00 02 <non-zero random bytes> 00 <message>, `size` bytes in total: {padded, rng}."
  def pkcs1_pad(rng, message, size), do: filler(rng, size - 3 - byte_size(message), <<>>, message)

  # One byte is drawn per attempt; zero bytes are discarded.
  defp filler(rng, left, acc, message) when byte_size(acc) >= left, do: {<<0, 2, acc::binary, 0, message::binary>>, rng}

  defp filler(rng, left, acc, message) do
    case Rng.bytes(rng, 1) do
      {<<0>>, rng} -> filler(rng, left, acc, message)
      {b, rng} -> filler(rng, left, acc <> b, message)
    end
  end

  @doc "The server's leak: does the decryption start with 00 02? Queries are counted by the caller."
  def make_oracle(key) do
    size = BigMath.byte_length(key.n)
    low = 2 <<< (8 * (size - 2))
    high = 3 <<< (8 * (size - 2))

    fn c ->
      m = BigMath.rsa_decrypt(key, c)
      low <= m and m < high
    end
  end

  @doc "Returns {padded plaintext as a number, one trace entry per round, oracle queries}."
  def attack(n, e, c, conforming) do
    b = 1 <<< (8 * (BigMath.byte_length(n) - 2))
    ctx = %{n: n, b: b, works: fn s -> conforming.(rem(c * pow(s, e, n), n)) end}
    next_round(ctx, [{2 * b, 3 * b - 1}], 0, 1, [], 0)
  end

  defp next_round(ctx, intervals, s, i, steps, queries) do
    %{n: n, b: b} = ctx

    {phase, s, queries} =
      cond do
        # Step 2a: the first multiplier, from n / 3B up.
        i == 1 -> count_up(ctx, "2a", ceil_div(n, 3 * b), queries)
        # Step 2b: several intervals left, keep counting up.
        length(intervals) > 1 -> count_up(ctx, "2b", s + 1, queries)
        # Step 2c: one interval, jump straight to good candidates.
        true -> step_2c(ctx, hd(intervals), s, queries)
      end

    # Step 3: every interval is narrowed by what the new multiplier tells us.
    intervals =
      for {lo, hi} <- intervals,
          r <- ceil_div(lo * s - 3 * b + 1, n)..Integer.floor_div(hi * s - 2 * b, n)//1,
          new_lo = max(lo, ceil_div(2 * b + r * n, s)),
          new_hi = min(hi, Integer.floor_div(3 * b - 1 + r * n, s)),
          new_lo <= new_hi do
        {new_lo, new_hi}
      end
      |> Enum.sort()
      |> union()

    width = intervals |> Enum.map(fn {lo, hi} -> hi - lo end) |> Enum.sum()
    step = %{round: i, phase: phase, s_bits: BigMath.bit_length(s), intervals: length(intervals), width_bits: BigMath.bit_length(width)}
    steps = [step | steps]

    case intervals do
      [{m, m}] -> {m, Enum.reverse(steps), queries}
      _ -> next_round(ctx, intervals, s, i + 1, steps, queries)
    end
  end

  # The first s >= start that the oracle accepts.
  defp count_up(ctx, phase, s, queries) do
    if ctx.works.(s), do: {phase, s, queries + 1}, else: count_up(ctx, phase, s + 1, queries + 1)
  end

  defp step_2c(%{n: n, b: b} = ctx, {lo, hi}, s, queries) do
    r = ceil_div(2 * (hi * s - 2 * b), n)
    try_r(ctx, lo, hi, r, queries)
  end

  # For each r, scan the s values that could map the interval into [2B, 3B).
  defp try_r(%{n: n, b: b} = ctx, lo, hi, r, queries) do
    first = ceil_div(2 * b + r * n, hi)
    last = Integer.floor_div(3 * b - 1 + r * n, lo)

    case scan(ctx, first, last, queries) do
      {:found, s, queries} -> {"2c", s, queries}
      {:none, queries} -> try_r(ctx, lo, hi, r + 1, queries)
    end
  end

  defp scan(_ctx, s, last, queries) when s > last, do: {:none, queries}

  defp scan(ctx, s, last, queries) do
    if ctx.works.(s), do: {:found, s, queries + 1}, else: scan(ctx, s + 1, last, queries + 1)
  end

  # Union of overlapping (or adjacent) sorted intervals.
  defp union(sorted) do
    sorted
    |> Enum.reduce([], fn
      {lo, hi}, [{plo, phi} | rest] when lo <= phi + 1 -> [{plo, max(phi, hi)} | rest]
      interval, acc -> [interval | acc]
    end)
    |> Enum.reverse()
  end

  def unpad(m, size) do
    block = pad_left(m, size)
    <<_::binary-2, rest::binary>> = block
    {pos, 1} = :binary.match(rest, <<0>>)
    binary_part(rest, pos + 1, byte_size(rest) - pos - 1)
  end

  defp pad_left(m, size) do
    bytes = BigMath.to_bytes(m)
    :binary.copy(<<0>>, max(size - byte_size(bytes), 0)) <> bytes
  end

  def run(seed, prime_bits, message) do
    {key, rng} = Rng.new(seed) |> BigMath.rsa_keygen(prime_bits)
    %{n: n, e: e} = key
    size = BigMath.byte_length(n)
    {padded, _rng} = pkcs1_pad(rng, message, size)
    c = pow(BigMath.from_bytes(padded), e, n)

    {m, steps, queries} = attack(n, e, c, make_oracle(key))
    text = unpad(m, size)
    block = pad_left(m, size)

    {text,
     %{
       modulus_bits: BigMath.bit_length(n),
       padded: Lib.hex(padded),
       steps: steps,
       rounds: length(steps),
       queries: queries,
       max_intervals: steps |> Enum.map(& &1.intervals) |> Enum.max(),
       recovered_block: Lib.hex(block),
       message: text,
       correct: block == padded
     }}
  end
end
