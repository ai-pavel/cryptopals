defmodule C51 do
  @moduledoc """
  Challenge 51 — Compression Ratio Side-Channel Attacks.

  The request is compressed before it is encrypted, and encryption does not hide length. If our
  injected text repeats part of the secret cookie, the request compresses better and gets shorter.
  Guessing the cookie one character at a time and watching the length reveals it.
  """

  @session_id "TmV2ZXIgcmV2ZWFsIHRoZSBXdS1UYW5nIFNlY3JldCE="
  @alphabet ~c"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
  # Bytes >= 144 cost 9 bits each in the fixed Huffman code, so each one shifts the output by one
  # bit relative to a byte boundary. No three-byte sequence repeats, so they never compress.
  # Payloads are Latin-1 text, one byte per character.
  @shifters (for i <- 0..127, into: <<>> do
               <<144 + if(i < 112, do: rem(i * 37, 112), else: rem((i - 112) * 41 + 3, 112))>>
             end)
  # A character that cannot be the next cookie character: the size of a wrong guess.
  @probe "~"
  @max_len 64

  def request(payload) do
    "POST / HTTP/1.1\r\nHost: hapless.com\r\nCookie: sessionid=#{@session_id}\r\n" <>
      "Content-Length: #{byte_size(payload)}\r\n\r\n" <> payload
  end

  # The oracle state: the generator, the mode and the number of calls so far.
  defp oracle(%{rng: rng, mode: mode, calls: calls} = st, payload) do
    packed = Deflate.compress(request(payload))
    # A fresh key and IV for every request.
    {key, rng} = Rng.bytes(rng, 16)

    {size, rng} =
      case mode do
        :stream ->
          {byte_size(Aes.ctr(key, 0, packed)), rng}

        :cbc ->
          {iv, rng} = Rng.bytes(rng, 16)
          {byte_size(Aes.cbc_encrypt(key, iv, Lib.pkcs7_pad(packed))), rng}
      end

    {size, %{st | rng: rng, calls: calls + 1}}
  end

  # Recovers the cookie one character at a time: {cookie, one trace entry per character, state}.
  defp recover(known, steps, st) when byte_size(known) >= @max_len, do: {known, Enum.reverse(steps), st}

  defp recover(known, steps, st) do
    case search(known, 0, -1, st) do
      # Nothing stands out: the cookie has ended.
      {nil, st} ->
        {known, Enum.reverse(steps), st}

      {{char, shift, low, wrong}, st} ->
        known = known <> char
        step = %{pos: byte_size(known) - 1, char: char, shift: shift, size: low, wrong_size: wrong}
        # Base64 padding marks the end.
        if char == "=" and rem(byte_size(known), 4) == 0,
          do: {known, Enum.reverse([step | steps]), st},
          else: recover(known, [step | steps], st)
    end
  end

  defp search(_known, shift, _previous, st) when shift == byte_size(@shifters), do: {nil, st}

  defp search(known, shift, previous, st) do
    prefix = binary_part(@shifters, 0, shift) <> "sessionid=" <> known
    {wrong, st} = oracle(st, prefix <> @probe)

    if wrong <= previous do
      # A wrong guess still fits in the same number of blocks: no signal here.
      search(known, shift + 1, wrong, st)
    else
      # A wrong guess has just spilled into a new byte or block; the right one may still fit.
      {sizes, st} = Enum.map_reduce(@alphabet, st, &oracle(&2, prefix <> <<&1>>))
      low = Enum.min(sizes)

      if low < wrong and Enum.count(sizes, &(&1 == low)) == 1,
        do: {{<<Enum.at(@alphabet, Enum.find_index(sizes, &(&1 == low)))>>, shift, low, wrong}, st},
        else: search(known, shift + 1, wrong, st)
    end
  end

  def solve do
    {results, _rng} =
      Enum.map_reduce([:stream, :cbc], Rng.new(51), fn mode, rng ->
        {found, steps, st} = recover("", [], %{rng: rng, mode: mode, calls: 0})
        {%{recovered: found, correct: found == @session_id, queries: st.calls, steps: steps}, st.rng}
      end)

    [stream, cbc] = results

    {stream.recovered,
     %{
       request_len: byte_size(request("")),
       compressed_len: byte_size(Deflate.compress(request(""))),
       alphabet: length(@alphabet),
       stream: stream,
       cbc: cbc
     }}
  end
end
