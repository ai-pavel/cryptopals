defmodule C04 do
  @moduledoc "Challenge 4 — Detect single-character XOR: find the one encrypted line."

  def solve do
    lines = Lib.read_lines("data/4.txt")

    per_line =
      for {line, i} <- Enum.with_index(lines, 1) do
        {key, score} = line |> Lib.unhex() |> Lib.best_single()
        %{line: i, key: key, score: score}
      end

    # max_by keeps the first maximum, so the earlier line wins a tie.
    %{line: win, key: key} = Enum.max_by(per_line, & &1.score)
    ciphertext = Enum.at(lines, win - 1)
    plaintext = ciphertext |> Lib.unhex() |> Lib.xor_single(key)

    {plaintext,
     %{
       per_line: per_line,
       winner: %{line: win, key: key, ciphertext: ciphertext, plaintext: plaintext}
     }}
  end
end
