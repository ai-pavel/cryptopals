defmodule C09 do
  @moduledoc "Challenge 9 — Implement PKCS#7 padding."

  @message "YELLOW SUBMARINE"

  def solve do
    padded = @message |> Lib.pkcs7_pad(20) |> Lib.hex()

    # For the player: the same message cut to every length, padded to 16-byte blocks.
    steps =
      for n <- 0..byte_size(@message) do
        out = @message |> binary_part(0, n) |> Lib.pkcs7_pad(16)
        %{len: n, pad: byte_size(out) - n, padded: Lib.hex(out)}
      end

    {padded, %{message: @message, block_size: 20, padded: padded, steps: steps}}
  end
end
