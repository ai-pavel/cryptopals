defmodule C15 do
  @moduledoc "Challenge 15 — PKCS#7 padding validation."

  @cases [
    "ICE ICE BABY\x04\x04\x04\x04",
    "ICE ICE BABY\x05\x05\x05\x05",
    "ICE ICE BABY\x01\x02\x03\x04",
    # A whole block of padding is valid.
    "YELLOW SUBMARINE" <> :binary.copy(<<16>>, 16),
    "ICE ICE BABY!!!\x01",
    # Zero is never a valid padding byte.
    "ICE ICE BABY\x00\x00\x00\x00",
    # Not a multiple of the block size.
    "ICE ICE BABY\x04\x04\x04"
  ]

  def solve do
    steps =
      for input <- @cases do
        case Lib.pkcs7_unpad(input) do
          {:ok, stripped} ->
            %{input: Lib.hex(input), valid: true, reason: "ok", stripped: stripped}

          {:error, reason} ->
            %{input: Lib.hex(input), valid: false, reason: Atom.to_string(reason), stripped: ""}
        end
      end

    {hd(steps).stripped, %{steps: steps}}
  end
end
