defmodule C11 do
  @moduledoc """
  Challenge 11 — An ECB/CBC detection oracle.

  The oracle encrypts under a fresh random key and a random mode. We feed it a long run of
  identical bytes: ECB turns equal plaintext blocks into equal ciphertext blocks, CBC does not.
  """

  @trials 16
  # Long enough to give two identical blocks after any 5-10 byte prefix.
  @probe String.duplicate("A", 48)

  @doc "Returns the ciphertext, what the oracle secretly did (for checking only) and the next rng."
  def oracle(rng, data) do
    {key, rng} = Rng.bytes(rng, 16)
    {prefix_len, rng} = Rng.randint(rng, 5, 10)
    {prefix, rng} = Rng.bytes(rng, prefix_len)
    {suffix_len, rng} = Rng.randint(rng, 5, 10)
    {suffix, rng} = Rng.bytes(rng, suffix_len)
    padded = Lib.pkcs7_pad(prefix <> data <> suffix)
    secret = %{prefix_len: prefix_len, suffix_len: suffix_len}

    case Rng.randint(rng, 0, 1) do
      {0, rng} ->
        {Aes.ecb_encrypt(key, padded), Map.put(secret, :mode, "ECB"), rng}

      {1, rng} ->
        {iv, rng} = Rng.bytes(rng, 16)
        {Aes.cbc_encrypt(key, iv, padded), Map.put(secret, :mode, "CBC"), rng}
    end
  end

  def detect(ct), do: if(Lib.count_repeats(ct) > 0, do: "ECB", else: "CBC")

  def solve do
    {steps, _rng} =
      Enum.map_reduce(1..@trials, Rng.new(11), fn trial, rng ->
        {ct, secret, rng} = oracle(rng, @probe)

        step =
          Map.merge(secret, %{
            trial: trial,
            blocks: ct |> Lib.blocks() |> Enum.map(&Lib.hex/1),
            repeats: Lib.count_repeats(ct),
            guess: detect(ct)
          })

        {step, rng}
      end)

    correct = Enum.count(steps, &(&1.guess == &1.mode))
    {"#{correct}/#{@trials}", %{probe_len: byte_size(@probe), steps: steps, correct: correct}}
  end
end
