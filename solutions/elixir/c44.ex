defmodule C44 do
  @moduledoc """
  Challenge 44 — DSA nonce recovery from repeated nonce.

  r depends only on the nonce, so two signatures with the same r used the same k. Subtracting the
  two signing equations cancels the private key: k = (m1 - m2) / (s1 - s2) mod q.
  """
  import BigMath, only: [hexnum: 1]

  @y String.to_integer(
       "2d026f4bf30195ede3a088da85e398ef869611d0f68f0713d51c9c1a3a26c95105d915e2d8cdf26d056b86b8a7b85519" <>
         "b1c23cc3ecdc6062650462e3063bd179c2a6581519f674a61f1d89a1fff27171ebc1b93d4dc57bceb7ae2430f98a6a4d" <>
         "83d8279ee65d71c1203d2c96d65ebbf7cce9d32971c3de5084cce04a2e147821",
       16
     )
  @expected_fingerprint "ca8f6f7c66fa362d40760d135b763eb8527d3d52"

  @doc "Groups of four lines: msg, s, r, m. Lines are not trimmed: each msg keeps its trailing space."
  def read_signatures(path) do
    path
    |> File.read!()
    |> String.split("\n", trim: true)
    |> Enum.map(fn line -> line |> String.split(": ", parts: 2) |> List.to_tuple() end)
    |> Enum.chunk_every(4)
    |> Enum.map(fn [{"msg", msg}, {"s", s}, {"r", r}, {"m", m}] ->
      %{msg: msg, s: String.to_integer(s), r: String.to_integer(r), m: String.to_integer(m, 16)}
    end)
  end

  def solve do
    sigs = read_signatures("data/44.txt")
    q = Dsa.q()

    # Group signatures by r; any group with two members shares a nonce.
    {pairs, _first_with_r} =
      sigs
      |> Enum.with_index()
      |> Enum.flat_map_reduce(%{}, fn {%{r: r}, i}, first ->
        case first do
          %{^r => j} -> {[[j, i]], first}
          _ -> {[], Map.put(first, r, i)}
        end
      end)

    [i, j] = hd(pairs)
    {a, b} = {Enum.at(sigs, i), Enum.at(sigs, j)}
    k = Integer.mod((a.m - b.m) * BigMath.invmod(Integer.mod(a.s - b.s, q), q), q)
    x = Dsa.key_from_nonce(a.m, a.r, a.s, k)

    {Dsa.fingerprint(x),
     %{
       signatures: for(s <- sigs, do: %{msg: s.msg, r: hexnum(s.r), s: hexnum(s.s), m: hexnum(s.m)}),
       pairs: pairs,
       used: [i, j],
       k: hexnum(k),
       x: hexnum(x),
       public_key_matches: BigMath.pow(Dsa.g(), x, Dsa.p()) == @y,
       fingerprint: Dsa.fingerprint(x),
       fingerprint_ok: Dsa.fingerprint(x) == @expected_fingerprint
     }}
  end
end
