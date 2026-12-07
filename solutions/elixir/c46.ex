defmodule C46 do
  @moduledoc """
  Challenge 46 — RSA parity oracle.

  The oracle tells only whether a decrypted number is even. Doubling the plaintext (multiplying the
  ciphertext by 2^e) and asking again reveals whether it wrapped past n — one bit of a binary search.
  """
  import Bitwise

  @secret Base.decode64!("VGhhdCdzIHdoeSBJIGZvdW5kIHlvdSBkb24ndCBwbGF5IGFyb3VuZCB3aXRoIHRoZSBGdW5reSBDb2xkIE1lZGluYQ==")
  # The trace keeps every 8th of the 1024 steps.
  @keep_every 8

  def solve do
    {key, _rng} = BigMath.rsa_keygen(Rng.new(46), 512)
    %{n: n, e: e} = key
    even? = fn c -> rem(BigMath.rsa_decrypt(key, c), 2) == 0 end

    c = BigMath.pow(BigMath.from_bytes(@secret), e, n)
    double = BigMath.pow(2, e, n)
    bits = BigMath.bit_length(n)

    # The plaintext lies in [n * lo / 2^i, n * hi / 2^i]; exact fractions avoid rounding drift.
    {steps, {_c, _lo, hi}} =
      Enum.flat_map_reduce(1..bits, {c, 0, 1}, fn i, {c, lo, hi} ->
        c = rem(c * double, n)
        even = even?.(c)
        # No wrap: the plaintext is in the lower half. Wrapped past n: the upper half.
        {lo, hi} = if even, do: {2 * lo, 2 * hi - 1}, else: {2 * lo + 1, 2 * hi}

        step =
          if rem(i, @keep_every) == 0 or i == bits,
            do: [%{i: i, even: even, upper: Lib.hex(BigMath.to_bytes(n * hi >>> i))}],
            else: []

        {step, {c, lo, hi}}
      end)

    recovered = BigMath.to_bytes(n * hi >>> bits)

    {recovered,
     %{
       bits: bits,
       queries: bits,
       keep_every: @keep_every,
       steps: steps,
       recovered: recovered,
       correct: recovered == @secret
     }}
  end
end
