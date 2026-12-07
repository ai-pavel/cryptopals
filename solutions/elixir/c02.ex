defmodule C02 do
  @moduledoc "Challenge 2 — Fixed XOR."

  @a "1c0111001f010100061a024b53535009181c"
  @b "686974207468652062756c6c277320657965"

  def solve do
    out = Lib.xor(Lib.unhex(@a), Lib.unhex(@b)) |> Lib.hex()
    {out, %{a: @a, b: @b, out: out}}
  end
end
