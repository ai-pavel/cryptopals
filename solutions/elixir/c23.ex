defmodule C23 do
  @moduledoc """
  Challenge 23 — Clone an MT19937 RNG from its output.

  Tempering is invertible, so each output reveals one state word. 624 outputs give the whole state,
  and from then on our copy produces the same numbers as the original.
  """

  @predict 1000

  def solve do
    {seed, _rng} = Rng.new(23) |> Rng.u32()
    {outputs, victim} = Enum.map_reduce(1..Mt.n(), Mt.new(seed), fn _, gen -> Mt.next(gen) end)

    clone = outputs |> Enum.map(&Mt.untemper/1) |> Mt.from_state()

    {pairs, _} =
      Enum.map_reduce(1..@predict, {victim, clone}, fn _, {victim, clone} ->
        {real, victim} = Mt.next(victim)
        {ours, clone} = Mt.next(clone)
        {{real, ours}, {victim, clone}}
      end)

    hits = Enum.count(pairs, fn {real, ours} -> real == ours end)
    sample = pairs |> Enum.take(8) |> Enum.map(fn {real, ours} -> %{real: real, predicted: ours} end)

    steps =
      outputs
      |> Enum.take(8)
      |> Enum.with_index()
      |> Enum.map(fn {y, i} -> %{index: i, out: y, stages: Mt.untemper_stages(y)} end)

    {"#{hits}/#{@predict}",
     %{observed: Mt.n(), steps: steps, sample: sample, hits: hits, predict: @predict}}
  end
end
