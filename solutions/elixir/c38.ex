defmodule C38 do
  @moduledoc """
  Challenge 38 — Offline dictionary attack on simplified SRP.

  Without the k*v term, B no longer depends on the password. An attacker posing as the server picks
  b, B, u and the salt itself, receives the client's proof, and can then test passwords offline.
  """
  import BigMath, only: [hexnum: 1, hmac_sha256: 2, pow: 3, sha256: 1]

  def solve do
    {n, g} = {BigMath.nist_p(), BigMath.nist_g()}
    words = Lib.read_lines("data/38.txt")
    # The victim's secret.
    {pick, rng} = Rng.new(38) |> Rng.randint(0, length(words) - 1)
    password = Enum.at(words, pick)

    # The client talks to what it believes is the server.
    {a, rng} = BigMath.rand_below(rng, n)
    big_a = pow(g, a, n)
    # The attacker answers with values of its own choosing.
    {salt, rng} = Rng.bytes(rng, 16)
    {b, rng} = BigMath.rand_below(rng, n)
    big_b = pow(g, b, n)
    {u_bytes, _rng} = Rng.bytes(rng, 16)
    u = BigMath.from_bytes(u_bytes)
    # The client computes its proof from the password.
    x = Srp.hash_int([salt, password])
    proof = hmac_sha256(sha256(Srp.dec(pow(big_b, a + u * x, n))), salt)

    # Offline: for each candidate, S = (A * g^(x*u))^b needs only public values and the attacker's b.
    steps =
      Enum.reduce_while(words, [], fn word, steps ->
        x_guess = Srp.hash_int([salt, word])
        s = pow(big_a * pow(g, x_guess * u, n), b, n)
        hit = hmac_sha256(sha256(Srp.dec(s)), salt) == proof
        steps = [%{word: word, match: hit} | steps]
        if hit, do: {:halt, steps}, else: {:cont, steps}
      end)

    found =
      case steps do
        [%{match: true, word: word} | _] -> word
        _ -> ""
      end

    {found,
     %{
       dictionary_size: length(words),
       A: hexnum(big_a),
       B: hexnum(big_b),
       u: hexnum(u),
       salt: Lib.hex(salt),
       proof: Lib.hex(proof),
       steps: Enum.reverse(steps),
       password: found,
       correct: found == password
     }}
  end
end
