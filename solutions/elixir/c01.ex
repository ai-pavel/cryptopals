defmodule C01 do
  @moduledoc "Challenge 1 — Convert hex to base64 (the base64 encoder is written by hand)."
  import Bitwise

  @input "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f" <>
           "6e6f7573206d757368726f6f6d"
  @alphabet "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

  # Three bytes become four 6-bit characters; a short tail is zero-filled and marked with '='.
  def base64_encode(<<chunk::binary-3, rest::binary>>), do: quad(chunk, 4) <> base64_encode(rest)
  def base64_encode(<<>>), do: ""
  def base64_encode(<<a, b>>), do: quad(<<a, b, 0>>, 3) <> "="
  def base64_encode(<<a>>), do: quad(<<a, 0, 0>>, 2) <> "=="

  # The first `keep` characters of a 24-bit group.
  defp quad(<<n::24>>, keep) do
    for shift <- Enum.take([18, 12, 6, 0], keep), into: "" do
      <<:binary.at(@alphabet, band(n >>> shift, 63))>>
    end
  end

  def solve do
    b64 = @input |> Lib.unhex() |> base64_encode()
    {b64, %{input_hex: @input, base64: b64}}
  end
end
