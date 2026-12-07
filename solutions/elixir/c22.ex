defmodule C22 do
  @moduledoc """
  Challenge 22 — Crack an MT19937 seed.

  A generator seeded with the current time has only as many possible seeds as there were seconds
  recently. We replay the clock backwards until the first output matches.
  The waiting is simulated with a virtual clock, so the run is instant and reproducible.
  """

  # Virtual "now" at the beginning, Unix seconds.
  @start 1_700_000_000

  defp first_output(seed), do: seed |> Mt.new() |> Mt.next() |> elem(0)

  @doc "Waits, seeds with the timestamp, waits again. Returns {first output, time now, secret seed}."
  def routine(rng) do
    {wait, rng} = Rng.randint(rng, 40, 1000)
    seed = @start + wait
    {wait, _rng} = Rng.randint(rng, 40, 1000)
    {first_output(seed), seed + wait, seed}
  end

  def solve do
    {output, now, true_seed} = routine(Rng.new(22))

    recent =
      Enum.reduce_while(now..(now - 3599)//-1, [], fn t, acc ->
        value = first_output(t)
        acc = [%{t: t, out: value, match: value == output} | acc]
        {if(value == output, do: :halt, else: :cont), acc}
      end)

    found = Enum.find_value(recent, fn s -> if s.match, do: s.t end)

    {to_string(found),
     %{
       output: output,
       now: now,
       tried: length(recent),
       # The last candidates before the hit.
       steps: recent |> Enum.take(12) |> Enum.reverse(),
       seed: found,
       correct: found == true_seed
     }}
  end
end
