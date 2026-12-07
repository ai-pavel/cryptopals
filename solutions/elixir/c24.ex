defmodule C24 do
  @moduledoc """
  Challenge 24 — Create the MT19937 stream cipher and break it.

  The key is a 16-bit seed, so there are only 65536 keystreams. Knowing the end of the plaintext is
  enough to test each one. The same idea detects a "random" token made from a time-seeded generator.
  """

  @known String.duplicate("A", 14)
  # Virtual clock, as in challenge 22.
  @start 1_700_000_000

  @doc "Is this password-reset token just MT19937 seeded with a recent timestamp? The seed or -1."
  def time_seed_of(token, now, window \\ 3600) do
    Enum.find(now..(now - window + 1)//-1, -1, &(Mt.keystream(&1, byte_size(token)) == token))
  end

  def solve do
    rng = Rng.new(24)
    {seed, rng} = Rng.randint(rng, 0, 0xFFFF)
    {prefix_len, rng} = Rng.randint(rng, 4, 20)
    {prefix, rng} = Rng.bytes(rng, prefix_len)
    ct = Mt.crypt(seed, prefix <> @known)

    # Part 1: brute-force the 16-bit seed using the known tail of the plaintext.
    n = byte_size(ct)
    k = byte_size(@known)
    # The keystream those bytes must have had.
    want = :crypto.exor(binary_part(ct, n - k, k), @known)
    found = Enum.find(0..0xFFFF, -1, &(binary_part(Mt.keystream(&1, n), n - k, k) == want))
    plaintext = Mt.crypt(found, ct)

    # Part 2: tokens.
    {wait, rng} = Rng.randint(rng, 0, 600)
    issued = @start + wait
    {wait, rng} = Rng.randint(rng, 1, 600)
    now = issued + wait
    weak_token = Mt.keystream(issued, 16)
    # Stands in for a token from a real random source.
    {strong_token, _rng} = Rng.bytes(rng, 16)

    {to_string(found),
     %{
       ciphertext: Lib.hex(ct),
       prefix_len: prefix_len,
       known: @known,
       seed: found,
       seeds_tried: found + 1,
       correct: found == seed,
       plaintext: Lib.hex(plaintext),
       tokens: [
         %{token: Lib.hex(weak_token), seed: time_seed_of(weak_token, now), now: now},
         %{token: Lib.hex(strong_token), seed: time_seed_of(strong_token, now), now: now}
       ]
     }}
  end
end
