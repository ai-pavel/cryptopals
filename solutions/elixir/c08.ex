defmodule C08 do
  @moduledoc "Challenge 8 — Detect AES in ECB mode: identical ciphertext blocks give ECB away."

  def solve do
    lines = Lib.read_lines("data/8.txt")

    per_line =
      for {line, i} <- Enum.with_index(lines, 1) do
        blocks = Lib.blocks(line, 32)
        %{line: i, repeats: length(blocks) - length(Enum.uniq(blocks))}
      end

    # max_by keeps the first maximum, so the earlier line wins a tie.
    win = Enum.max_by(per_line, & &1.repeats).line

    {Integer.to_string(win),
     %{
       per_line: per_line,
       winner: %{line: win, blocks: lines |> Enum.at(win - 1) |> Lib.blocks(32)}
     }}
  end
end
