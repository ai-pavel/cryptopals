defmodule C21 do
  @moduledoc "Challenge 21 — Implement the MT19937 Mersenne Twister RNG."

  # The reference implementation's default seed and its well-known first output.
  @seed 5489
  @known_first 3_499_211_612

  def solve do
    {steps, _gen} =
      Enum.map_reduce(0..9, Mt.new(@seed), fn i, gen ->
        {raw, gen} = Mt.raw(gen)
        {%{index: i, raw: raw, stages: Mt.temper_stages(raw)}, gen}
      end)

    first = hd(steps).stages |> List.last()

    {to_string(first),
     %{
       seed: @seed,
       # State right after seeding, before the first twist.
       state_head: @seed |> Mt.new() |> Mt.state() |> Enum.take(6),
       steps: steps,
       known_first: @known_first,
       matches: first == @known_first
     }}
  end
end
