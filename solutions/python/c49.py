"""Challenge 49 — CBC-MAC Message Forgery.

CBC-MAC is the last block of a CBC encryption. Two classic mistakes:
1. letting the sender choose the IV — it gives full control over the first message block;
2. MACing variable-length messages — a MAC is a valid "IV" for continuing with another message.
"""
from aes import cbc_encrypt
from lib import Rng, blocks, pkcs7_pad

KEY = Rng(49).bytes(16)


def cbc_mac(message: bytes, iv: bytes) -> bytes:
    return cbc_encrypt(KEY, iv, pkcs7_pad(message))[-16:]


def xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def parse_transfers(message: bytes) -> list[dict]:
    """Protocol 2 server: from=X&tx_list=to:amount;to:amount. Malformed entries are skipped."""
    text = message.decode("latin-1")
    sender = text.split("&")[0].removeprefix("from=")
    out = []
    for entry in text.split("tx_list=", 1)[1].split(";"):
        to, _, amount = entry.partition(":")
        if to.isalnum() and amount.isdigit():
            out.append({"from": sender, "to": to, "amount": int(amount)})
    return out


def solve():
    rng = Rng(4949)

    # --- Protocol 1: message || IV || MAC, the client picks the IV.
    # The attacker can get this signed, because it only moves the attacker's own money.
    mine = b"from=mally&to=mally&amount=1000000"
    iv = rng.bytes(16)
    mac = cbc_mac(mine, iv)
    # Change the first block and compensate in the IV: block0 XOR IV stays the same.
    forged = b"from=alice&to=mally&amount=1000000"
    forged_iv = xor(iv, xor(mine[:16], forged[:16]))
    part1 = {
        "signed": mine.decode(), "iv": iv.hex(), "mac": mac.hex(),
        "forged": forged.decode(), "forged_iv": forged_iv.hex(),
        "accepted": cbc_mac(forged, forged_iv) == mac,
    }

    # --- Protocol 2: message || MAC, fixed zero IV, a list of transfers.
    zero = bytes(16)
    captured = b"from=alice&tx_list=bob:10;carol:25"
    captured_mac = cbc_mac(captured, zero)
    # A second message the attacker can get signed for its own account.
    extra = b"from=mally&tx_list=mally:1;mally:1000000"
    extra_mac = cbc_mac(extra, zero)
    # Continue the victim's CBC chain: its MAC plays the role of the IV for our message.
    forged2 = pkcs7_pad(captured) + xor(extra[:16], captured_mac) + extra[16:]
    part2 = {
        "captured": captured.decode(), "captured_mac": captured_mac.hex(),
        "extra": extra.decode(), "extra_mac": extra_mac.hex(),
        "forged_blocks": [b.hex() for b in blocks(forged2)],
        "forged_mac": extra_mac.hex(),
        "accepted": cbc_mac(forged2, zero) == extra_mac,
        "transfers": parse_transfers(forged2),
    }

    stolen = (1000000 if part1["accepted"] else 0) + sum(
        t["amount"] for t in part2["transfers"] if t["from"] == "alice" and t["to"] == "mally")
    return str(stolen), {"controlled_iv": part1, "length_extension": part2, "stolen": stolen}
