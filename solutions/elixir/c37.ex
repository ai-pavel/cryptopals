defmodule C37 do
  @moduledoc """
  Challenge 37 — Break SRP with a zero key.

  The server computes S = (A * v^u)^b mod N. If the client sends A = 0 (or any multiple of N),
  S is 0 no matter what the password is, so the client can compute the proof without knowing it.
  """
  import BigMath, only: [hmac_sha256: 2, sha256: 1]

  @password "correct horse battery staple"

  def solve do
    {server, rng} = Srp.server(Rng.new(37), @password)
    n = Srp.n()

    {cases, _} =
      Enum.map_reduce([{"0", 0}, {"N", n}, {"2N", 2 * n}], {server, rng}, fn {name, big_a}, {server, rng} ->
        {server, rng} = Srp.hello(server, rng, big_a)
        # We know S will be 0.
        proof = hmac_sha256(sha256(Srp.dec(0)), server.salt)
        {ok, server} = Srp.check(server, proof)
        {%{A: name, server_s: BigMath.hexnum(server.s), proof: Lib.hex(proof), ok: ok}, {server, rng}}
      end)

    {"#{Enum.count(cases, & &1.ok)}/#{length(cases)}", %{cases: cases}}
  end
end
