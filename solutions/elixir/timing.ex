defmodule Timing do
  @moduledoc """
  A simulated server with a timing leak, shared by challenges 31 and 32.

  Instead of a real web server and real sleeping, the server reports how long the request "took" on
  a virtual clock: a fixed cost, a delay per compared byte, and random jitter. The attack code is
  the same as against a real server, but the run is instant and identical in every language.

  The server is an immutable struct: every request returns the updated server, which carries the
  jitter generator, the request counter and the virtual clock.
  """

  # Fixed cost of a request, microseconds.
  @base_us 1000
  # Network and scheduling noise: uniform 0..@jitter_us.
  @jitter_us 2000

  defstruct [:rng, :delay_us, :expected, requests: 0, clock_us: 0]

  def jitter_us, do: @jitter_us

  def server(seed, delay_us, file) do
    {key, rng} = Rng.new(seed) |> Rng.bytes(16)
    # The valid signature, never sent to the client.
    %Timing{rng: rng, delay_us: delay_us, expected: Hashes.hmac_sha1(key, file)}
  end

  @doc """
  Returns {HTTP 200?, elapsed microseconds, server}. The comparison stops at the first wrong byte.
  """
  def request(%Timing{expected: expected} = server, signature) do
    {jitter, rng} = Rng.randint(server.rng, 0, @jitter_us)
    common = :binary.longest_common_prefix([expected, signature])
    shortest = min(byte_size(expected), byte_size(signature))
    ok = common == shortest
    # One "sleep" per compared byte, including the first wrong one.
    compared = if ok, do: shortest, else: common + 1
    elapsed = @base_us + jitter + compared * server.delay_us

    {ok, elapsed,
     %{server | rng: rng, requests: server.requests + 1, clock_us: server.clock_us + elapsed}}
  end

  @doc """
  Recovers the signature byte by byte: the right byte makes the request slower.

  Each candidate is timed `rounds` times and the totals are compared. For the last byte timing
  says nothing (right and wrong guesses compare all 20 bytes), so the HTTP status decides.
  Returns {signature, steps, server}.
  """
  def attack(server, rounds) do
    {steps, {known, server}} =
      Enum.map_reduce(0..19, {:binary.copy(<<0>>, 20), server}, fn pos, {known, server} ->
        <<head::binary-size(^pos), _, tail::binary>> = known

        {totals, {accepted, server}} =
          Enum.map_reduce(0..255, {-1, server}, fn guess, {accepted, server} ->
            candidate = <<head::binary, guess, tail::binary>>

            Enum.reduce(1..rounds, {0, {accepted, server}}, fn _, {total, {accepted, server}} ->
              {ok, elapsed, server} = request(server, candidate)
              accepted = if ok and accepted < 0, do: guess, else: accepted
              {total + elapsed, {accepted, server}}
            end)
          end)

        indexed = Enum.with_index(totals)
        # Slowest; on a tie the first (smaller) byte wins.
        {_, slowest} = Enum.max_by(indexed, &elem(&1, 0))
        best = if accepted >= 0, do: accepted, else: slowest
        total = Enum.at(totals, best)
        runner_up = for({t, g} <- indexed, g != best, do: t) |> Enum.max()

        step = %{pos: pos, byte: best, total_us: total, margin_us: total - runner_up, totals: totals}
        {step, {<<head::binary, best, tail::binary>>, server}}
      end)

    {known, steps, server}
  end
end
