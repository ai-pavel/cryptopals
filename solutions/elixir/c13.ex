defmodule C13 do
  @moduledoc """
  Challenge 13 — ECB cut-and-paste.

  ECB blocks are independent, so ciphertext blocks from different messages can be recombined.
  We build a block that decrypts to "admin" + padding and paste it after "...&role=".
  """

  defp key, do: Rng.new(13) |> Rng.bytes(16) |> elem(0)

  def parse_kv(text) do
    for pair <- String.split(text, "&"), into: %{} do
      [k, v] = String.split(pair, "=", parts: 2)
      {k, v}
    end
  end

  # Eats the metacharacters.
  def profile_for(email), do: "email=#{String.replace(email, ["&", "="], "")}&uid=10&role=user"

  def oracle(email), do: Aes.ecb_encrypt(key(), Lib.pkcs7_pad(profile_for(email)))

  # One oracle call. `plain` is what happens inside the oracle; the attacker only sees `cipher`.
  defp step(title, email, take) do
    %{
      title: title,
      email_hex: Lib.hex(email),
      plain: email |> profile_for() |> Lib.pkcs7_pad() |> hex_blocks(),
      cipher: email |> oracle() |> hex_blocks(),
      take: take
    }
  end

  defp hex_blocks(data), do: data |> Lib.blocks() |> Enum.map(&Lib.hex/1)

  def solve do
    # "email=" is 6 bytes and "&uid=10&role=" is 13, so a 13-byte email ends block 1 right after "role=".
    email_a = "foo12@bar.com"
    # 10 filler bytes complete block 0; block 1 is then exactly "admin" plus valid padding.
    email_b = String.duplicate("A", 10) <> Lib.pkcs7_pad("admin")

    a = step("prefix", email_a, [0, 1])
    b = step("admin", email_b, [1])
    [a0, a1 | _] = a.cipher
    [_, b1 | _] = b.cipher
    forged = Lib.unhex(a0 <> a1 <> b1)

    decrypted = key() |> Aes.ecb_decrypt(forged) |> Lib.pkcs7_unpad!()
    profile = parse_kv(decrypted)

    {profile["role"],
     %{steps: [a, b], forged: hex_blocks(forged), decrypted: decrypted, profile: profile}}
  end
end
