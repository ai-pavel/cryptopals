defmodule C36 do
  @moduledoc """
  Challenge 36 — Implement Secure Remote Password (SRP).

  The server proves nothing about the password it does not already store, and an eavesdropper sees
  only values that do not allow an offline guess. Both sides must arrive at the same secret S.
  """
  import BigMath, only: [hexnum: 1]

  @email "alice@example.com"
  @password "correct horse battery staple"

  def login(rng, server, password) do
    {a, rng} = BigMath.rand_below(rng, Srp.n())
    big_a = BigMath.pow(Srp.g(), a, Srp.n())
    {server, rng} = Srp.hello(server, rng, big_a)
    {proof, s} = Srp.client_proof(server.salt, password, a, big_a, server.big_b)
    {ok, server} = Srp.check(server, proof)

    {%{A: hexnum(big_a), B: hexnum(server.big_b), salt: Lib.hex(server.salt), proof: Lib.hex(proof),
       client_s: hexnum(s), server_s: hexnum(server.s), ok: ok}, server, rng}
  end

  def solve do
    {server, rng} = Srp.server(Rng.new(36), @password)
    {good, server, rng} = login(rng, server, @password)
    {bad, server, _rng} = login(rng, server, "wrong password")

    {if(good.ok and not bad.ok, do: "OK", else: "FAIL"),
     %{email: @email, verifier: hexnum(server.v), good: good, bad: bad}}
  end
end
