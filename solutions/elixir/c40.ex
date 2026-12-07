defmodule C40 do
  @moduledoc """
  Challenge 40 — Implement an E=3 RSA Broadcast attack.

  The same message encrypted with e = 3 under three different keys gives m^3 modulo three numbers.
  The Chinese Remainder Theorem combines them into m^3 itself, and a plain cube root finishes it.
  """
  import BigMath, only: [hexnum: 1]

  @message "The same secret sent to three friends"

  def solve do
    m = BigMath.from_bytes(@message)
    {keys, _rng} = Enum.map_reduce(1..3, Rng.new(40), fn _, rng -> BigMath.rsa_keygen(rng) end)
    # All the attacker sees.
    captured = for k <- keys, do: %{n: k.n, c: BigMath.pow(m, 3, k.n)}

    # CRT: result = sum of c_i * (N / n_i) * invmod(N / n_i, n_i), taken mod N.
    big_n = captured |> Enum.map(& &1.n) |> Enum.product()

    terms =
      for %{n: n, c: c} <- captured do
        ms = div(big_n, n)
        c * ms * BigMath.invmod(ms, n)
      end

    # Equals m^3 exactly, because m^3 < n0 * n1 * n2.
    cube = rem(Enum.sum(terms), big_n)
    root = BigMath.icbrt(cube)
    text = BigMath.to_bytes(root)

    {text,
     %{
       captured: for(%{n: n, c: c} <- captured, do: %{n: hexnum(n), c: hexnum(c)}),
       terms: for(t <- terms, do: hexnum(rem(t, big_n))),
       cube: hexnum(cube),
       root: hexnum(root),
       exact: root * root * root == cube,
       message: text
     }}
  end
end
