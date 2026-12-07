defmodule Main do
  @moduledoc """
  Runs one challenge: elixir -pa .build/elixir -e "Main.main(System.argv())" <number>.

  Prints a JSON trace to stdout: {challenge, language, answer, elapsed_us, data}.
  Challenge N lives in module CNN (C01, C02, ...) and exposes solve/0 returning {answer, data}.
  """

  def main([arg | _]) do
    n = String.to_integer(arg)
    solver = Module.concat([:"C#{String.pad_leading(arg, 2, "0")}"])
    Code.ensure_loaded!(solver)

    start = System.monotonic_time(:microsecond)
    {answer, data} = solver.solve()
    elapsed_us = System.monotonic_time(:microsecond) - start

    %{challenge: n, language: "elixir", answer: answer, elapsed_us: elapsed_us, data: data}
    |> JSON.encode_to_iodata!()
    |> IO.write()
  end
end
