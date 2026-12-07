defmodule C49 do
  @moduledoc """
  Challenge 49 — CBC-MAC Message Forgery.

  CBC-MAC is the last block of a CBC encryption. Two classic mistakes:
  1. letting the sender choose the IV — it gives full control over the first message block;
  2. MACing variable-length messages — a MAC is a valid "IV" for continuing with another message.
  """

  defp key, do: Rng.new(49) |> Rng.bytes(16) |> elem(0)

  def cbc_mac(message, iv) do
    ct = Aes.cbc_encrypt(key(), iv, Lib.pkcs7_pad(message))
    binary_part(ct, byte_size(ct) - 16, 16)
  end

  @doc "Protocol 2 server: from=X&tx_list=to:amount;to:amount. Malformed entries are skipped."
  def parse_transfers(message) do
    text = :unicode.characters_to_binary(message, :latin1)
    sender = text |> String.split("&") |> hd() |> String.replace_prefix("from=", "")
    [_, list] = String.split(text, "tx_list=", parts: 2)

    for entry <- String.split(list, ";"),
        # An entry without ":" does not match and is skipped too.
        [to, amount] <- [String.split(entry, ":", parts: 2)],
        to =~ ~r/^[\p{L}\p{N}]+$/u and amount =~ ~r/^[0-9]+$/,
        do: %{from: sender, to: to, amount: String.to_integer(amount)}
  end

  def solve do
    # --- Protocol 1: message || IV || MAC, the client picks the IV.
    # The attacker can get this signed, because it only moves the attacker's own money.
    mine = "from=mally&to=mally&amount=1000000"
    {iv, _rng} = Rng.new(4949) |> Rng.bytes(16)
    mac = cbc_mac(mine, iv)
    # Change the first block and compensate in the IV: block0 XOR IV stays the same.
    forged = "from=alice&to=mally&amount=1000000"
    forged_iv = Lib.xor(iv, Lib.xor(mine, forged))

    part1 = %{
      signed: mine,
      iv: Lib.hex(iv),
      mac: Lib.hex(mac),
      forged: forged,
      forged_iv: Lib.hex(forged_iv),
      accepted: cbc_mac(forged, forged_iv) == mac
    }

    # --- Protocol 2: message || MAC, fixed zero IV, a list of transfers.
    zero = <<0::128>>
    captured = "from=alice&tx_list=bob:10;carol:25"
    captured_mac = cbc_mac(captured, zero)
    # A second message the attacker can get signed for its own account.
    extra = "from=mally&tx_list=mally:1;mally:1000000"
    extra_mac = cbc_mac(extra, zero)
    # Continue the victim's CBC chain: its MAC plays the role of the IV for our message.
    <<head::binary-16, tail::binary>> = extra
    forged2 = Lib.pkcs7_pad(captured) <> Lib.xor(head, captured_mac) <> tail
    transfers = parse_transfers(forged2)

    part2 = %{
      captured: captured,
      captured_mac: Lib.hex(captured_mac),
      extra: extra,
      extra_mac: Lib.hex(extra_mac),
      forged_blocks: Enum.map(Lib.blocks(forged2), &Lib.hex/1),
      forged_mac: Lib.hex(extra_mac),
      accepted: cbc_mac(forged2, zero) == extra_mac,
      transfers: transfers
    }

    stolen =
      if(part1.accepted, do: 1_000_000, else: 0) +
        for %{from: "alice", to: "mally", amount: a} <- transfers, reduce: 0, do: (acc -> acc + a)

    {Integer.to_string(stolen), %{controlled_iv: part1, length_extension: part2, stolen: stolen}}
  end
end
