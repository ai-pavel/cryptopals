defmodule C41 do
  @moduledoc """
  Challenge 41 — Implement unpadded message recovery oracle.

  Textbook RSA is multiplicative: Enc(a) * Enc(b) = Enc(a * b). Multiplying a captured ciphertext
  by Enc(S) gives a different ciphertext whose decryption is the original plaintext times S.
  """
  import BigMath, only: [hexnum: 1, pow: 3]

  @message "{ time: 1356304276, social: '555-55-5555' }"

  @doc "The server decrypts anything once; it remembers hashes of what it has already seen."
  def decrypt(%{key: key, seen: seen} = server, c) do
    tag = c |> BigMath.to_bytes() |> Hashes.sha1()

    if MapSet.member?(seen, tag),
      do: {:error, :replay},
      else: {:ok, BigMath.rsa_decrypt(key, c), %{server | seen: MapSet.put(seen, tag)}}
  end

  def solve do
    {key, rng} = BigMath.rsa_keygen(Rng.new(41))
    %{n: n, e: e} = key
    c = pow(BigMath.from_bytes(@message), e, n)
    # The legitimate user already sent it.
    {:ok, _, server} = decrypt(%{key: key, seen: MapSet.new()}, c)
    rejected = decrypt(server, c) == {:error, :replay}

    {s, _rng} = BigMath.rand_below(rng, n - 2)
    s = s + 2
    c_blinded = rem(pow(s, e, n) * c, n)
    {:ok, p_blinded, _server} = decrypt(server, c_blinded)
    recovered = BigMath.to_bytes(rem(p_blinded * BigMath.invmod(s, n), n))

    {recovered,
     %{
       n: hexnum(n),
       e: e,
       c: hexnum(c),
       replay_rejected: rejected,
       s: hexnum(s),
       c_blinded: hexnum(c_blinded),
       p_blinded: hexnum(p_blinded),
       recovered: recovered
     }}
  end
end
