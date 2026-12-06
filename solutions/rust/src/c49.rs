//! Challenge 49 — CBC-MAC Message Forgery.
//!
//! CBC-MAC is the last block of a CBC encryption. Two classic mistakes:
//! 1. letting the sender choose the IV — it gives full control over the first message block;
//! 2. MACing variable-length messages — a MAC is a valid "IV" for continuing with another message.
use cryptopals::{cbc_encrypt, hex_blocks, hex_encode, latin1, pkcs7_pad, xor, Rng};
use serde_json::{json, Value};

struct Transfer {
    from: String,
    to: String,
    amount: u64,
}

/// Protocol 2 server: from=X&tx_list=to:amount;to:amount. Malformed entries are skipped.
fn parse_transfers(message: &[u8]) -> Vec<Transfer> {
    let text = latin1(message);
    let first = text.split('&').next().unwrap();
    let sender = first.strip_prefix("from=").unwrap_or(first);
    let list = text.split_once("tx_list=").expect("no tx_list").1;
    list.split(';')
        .filter_map(|entry| entry.split_once(':'))
        .filter(|(to, amount)| {
            !to.is_empty() && to.chars().all(char::is_alphanumeric)
                && !amount.is_empty() && amount.bytes().all(|b| b.is_ascii_digit())
        })
        .map(|(to, amount)| Transfer { from: sender.into(), to: to.into(), amount: amount.parse().unwrap() })
        .collect()
}

pub fn solve() -> (String, Value) {
    let key = Rng::new(49).bytes(16);
    let cbc_mac = |message: &[u8], iv: &[u8]| {
        let encrypted = cbc_encrypt(&key, iv, &pkcs7_pad(message, 16));
        encrypted[encrypted.len() - 16..].to_vec()
    };
    let mut rng = Rng::new(4949);

    // --- Protocol 1: message || IV || MAC, the client picks the IV.
    // The attacker can get this signed, because it only moves the attacker's own money.
    let mine = "from=mally&to=mally&amount=1000000";
    let iv = rng.bytes(16);
    let mac = cbc_mac(mine.as_bytes(), &iv);
    // Change the first block and compensate in the IV: block0 XOR IV stays the same.
    let forged = "from=alice&to=mally&amount=1000000";
    let forged_iv = xor(&iv, &xor(mine.as_bytes(), &forged.as_bytes()[..16]));
    let accepted = cbc_mac(forged.as_bytes(), &forged_iv) == mac;
    let part1 = json!({
        "signed": mine, "iv": hex_encode(&iv), "mac": hex_encode(&mac),
        "forged": forged, "forged_iv": hex_encode(&forged_iv),
        "accepted": accepted,
    });

    // --- Protocol 2: message || MAC, fixed zero IV, a list of transfers.
    let zero = [0u8; 16];
    let captured = "from=alice&tx_list=bob:10;carol:25";
    let captured_mac = cbc_mac(captured.as_bytes(), &zero);
    // A second message the attacker can get signed for its own account.
    let extra = "from=mally&tx_list=mally:1;mally:1000000";
    let extra_mac = cbc_mac(extra.as_bytes(), &zero);
    // Continue the victim's CBC chain: its MAC plays the role of the IV for our message.
    let (extra_head, extra_tail) = extra.as_bytes().split_at(16);
    let forged2 = [pkcs7_pad(captured.as_bytes(), 16), xor(extra_head, &captured_mac), extra_tail.to_vec()].concat();
    let transfers = parse_transfers(&forged2);
    let part2 = json!({
        "captured": captured, "captured_mac": hex_encode(&captured_mac),
        "extra": extra, "extra_mac": hex_encode(&extra_mac),
        "forged_blocks": hex_blocks(&forged2),
        "forged_mac": hex_encode(&extra_mac),
        "accepted": cbc_mac(&forged2, &zero) == extra_mac,
        "transfers": transfers.iter().map(|t| json!({
            "from": t.from, "to": t.to, "amount": t.amount,
        })).collect::<Vec<_>>(),
    });

    let from_alice = transfers.iter().filter(|t| t.from == "alice" && t.to == "mally").map(|t| t.amount).sum::<u64>();
    let stolen = if accepted { 1_000_000 } else { 0 } + from_alice;
    (stolen.to_string(), json!({"controlled_iv": part1, "length_extension": part2, "stolen": stolen}))
}
