defmodule C31 do
  @moduledoc """
  Challenge 31 — Implement and break HMAC-SHA1 with an artificial timing leak.

  The server compares the signature byte by byte and pauses 50 ms after each byte. A request with
  one more correct byte takes 50 ms longer, so the signature can be guessed one byte at a time.
  """

  @file_name "foo"
  @delay_us 50_000

  def solve do
    server = Timing.server(31, @delay_us, @file_name)
    {signature, steps, server} = Timing.attack(server, 1)
    {ok, _elapsed, server} = Timing.request(server, signature)

    {Lib.hex(signature),
     %{
       file: @file_name,
       delay_us: @delay_us,
       rounds: 1,
       steps: steps,
       requests: server.requests,
       signature: Lib.hex(signature),
       accepted: ok,
       # What the same attack would cost against a real server that really sleeps.
       real_time_s: div(server.clock_us, 1_000_000)
     }}
  end
end
