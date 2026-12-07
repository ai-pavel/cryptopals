defmodule C32 do
  @moduledoc """
  Challenge 32 — Break HMAC-SHA1 with a slightly less artificial timing leak.

  With a 0.5 ms delay the signal is smaller than the jitter, so one measurement per candidate is
  not enough. Repeating each measurement and comparing the totals averages the noise away.
  """

  @file_name "foo"
  @delay_us 500
  @rounds 80

  def solve do
    # First show that the challenge 31 method (a single measurement) now fails.
    naive_server = Timing.server(32, @delay_us, @file_name)
    {naive, _steps, naive_server} = Timing.attack(naive_server, 1)
    {naive_ok, _elapsed, naive_server} = Timing.request(naive_server, naive)
    naive_prefix = :binary.longest_common_prefix([naive, naive_server.expected])

    server = Timing.server(32, @delay_us, @file_name)
    {signature, steps, server} = Timing.attack(server, @rounds)
    {ok, _elapsed, server} = Timing.request(server, signature)

    {Lib.hex(signature),
     %{
       file: @file_name,
       delay_us: @delay_us,
       jitter_us: Timing.jitter_us(),
       naive: %{rounds: 1, accepted: naive_ok, correct_bytes: naive_prefix},
       rounds: @rounds,
       steps: steps,
       requests: server.requests,
       real_time_s: div(server.clock_us, 1_000_000),
       signature: Lib.hex(signature),
       accepted: ok
     }}
  end
end
