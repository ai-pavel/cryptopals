defmodule Srp do
  @moduledoc """
  Secure Remote Password (SRP), shared by challenges 36 and 37.

  Integers are hashed as their decimal ASCII text, and a hash becomes an integer by reading its
  digest as a big-endian number.
  """
  import BigMath, only: [pow: 3, sha256: 1, hmac_sha256: 2]

  @k 3

  def n, do: BigMath.nist_p()
  def g, do: BigMath.nist_g()

  def hash_int(parts), do: parts |> IO.iodata_to_binary() |> sha256() |> BigMath.from_bytes()

  def dec(n), do: Integer.to_string(n)

  @doc "Stores a salt and a verifier v = g^x, never the password: {server, rng}."
  def server(rng, password) do
    {salt, rng} = Rng.bytes(rng, 16)
    x = hash_int([salt, password])
    {%{salt: salt, v: pow(g(), x, n())}, rng}
  end

  @doc "Receives A, picks b and answers with B = k*v + g^b (read salt and B from the result)."
  def hello(server, rng, big_a) do
    {b, rng} = BigMath.rand_below(rng, n())
    big_b = rem(@k * server.v + pow(g(), b, n()), n())
    {Map.merge(server, %{big_a: big_a, b: b, big_b: big_b}), rng}
  end

  @doc "Checks the client's proof; the server's secret S is kept under :s. Returns {ok, server}."
  def check(server, proof) do
    u = hash_int([dec(server.big_a), dec(server.big_b)])
    s = pow(server.big_a * pow(server.v, u, n()), server.b, n())
    {hmac_sha256(sha256(dec(s)), server.salt) == proof, Map.put(server, :s, s)}
  end

  @doc "The honest client's side: returns the HMAC it sends and the secret S it computed."
  def client_proof(salt, password, a, big_a, big_b) do
    u = hash_int([dec(big_a), dec(big_b)])
    x = hash_int([salt, password])
    s = pow(big_b - @k * pow(g(), x, n()), a + u * x, n())
    {hmac_sha256(sha256(dec(s)), salt), s}
  end
end
