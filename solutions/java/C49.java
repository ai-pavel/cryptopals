import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

/**
 * Challenge 49 — CBC-MAC Message Forgery.
 *
 * CBC-MAC is the last block of a CBC encryption. Two classic mistakes:
 * 1. letting the sender choose the IV — it gives full control over the first message block;
 * 2. MACing variable-length messages — a MAC is a valid "IV" for continuing with another message.
 */
public final class C49 {
    private static final byte[] KEY = new Lib.Rng(49).bytes(16);

    static byte[] cbcMac(byte[] message, byte[] iv) {
        var out = Lib.cbcEncrypt(KEY, iv, Lib.pkcs7Pad(message));
        return Arrays.copyOfRange(out, out.length - 16, out.length);
    }

    /** Protocol 2 server: from=X&tx_list=to:amount;to:amount. Malformed entries are skipped. */
    static List<Map<String, Object>> parseTransfers(byte[] message) {
        var text = new String(message, StandardCharsets.ISO_8859_1);
        var sender = text.split("&")[0].replaceFirst("^from=", "");
        var out = new ArrayList<Map<String, Object>>();
        for (var entry : text.substring(text.indexOf("tx_list=") + 8).split(";")) {
            var parts = entry.split(":", 2);
            String to = parts[0], amount = parts.length > 1 ? parts[1] : "";
            if (!to.isEmpty() && to.chars().allMatch(Character::isLetterOrDigit) && amount.matches("[0-9]+")) {
                out.add(Lib.obj("from", sender, "to", to, "amount", Integer.parseInt(amount)));
            }
        }
        return out;
    }

    public static Lib.Result solve() {
        var rng = new Lib.Rng(4949);

        // --- Protocol 1: message || IV || MAC, the client picks the IV.
        // The attacker can get this signed, because it only moves the attacker's own money.
        var mine = Lib.bytes("from=mally&to=mally&amount=1000000");
        var iv = rng.bytes(16);
        var mac = cbcMac(mine, iv);
        // Change the first block and compensate in the IV: block0 XOR IV stays the same.
        var forged = Lib.bytes("from=alice&to=mally&amount=1000000");
        var forgedIv = Lib.xorRepeat(iv, Lib.xorRepeat(Arrays.copyOf(mine, 16), forged));
        boolean accepted1 = Arrays.equals(cbcMac(forged, forgedIv), mac);
        var part1 = Lib.obj(
            "signed", Lib.text(mine), "iv", Lib.hex(iv), "mac", Lib.hex(mac),
            "forged", Lib.text(forged), "forged_iv", Lib.hex(forgedIv),
            "accepted", accepted1);

        // --- Protocol 2: message || MAC, fixed zero IV, a list of transfers.
        var zero = new byte[16];
        var captured = Lib.bytes("from=alice&tx_list=bob:10;carol:25");
        var capturedMac = cbcMac(captured, zero);
        // A second message the attacker can get signed for its own account.
        var extra = Lib.bytes("from=mally&tx_list=mally:1;mally:1000000");
        var extraMac = cbcMac(extra, zero);
        // Continue the victim's CBC chain: its MAC plays the role of the IV for our message.
        var forged2 = Lib.concat(Lib.pkcs7Pad(captured), Lib.xorRepeat(capturedMac, extra),
            Arrays.copyOfRange(extra, 16, extra.length));
        var transfers = parseTransfers(forged2);
        var part2 = Lib.obj(
            "captured", Lib.text(captured), "captured_mac", Lib.hex(capturedMac),
            "extra", Lib.text(extra), "extra_mac", Lib.hex(extraMac),
            "forged_blocks", Lib.hexBlocks(forged2),
            "forged_mac", Lib.hex(extraMac),
            "accepted", Arrays.equals(cbcMac(forged2, zero), extraMac),
            "transfers", transfers);

        int stolen = (accepted1 ? 1000000 : 0) + transfers.stream()
            .filter(t -> t.get("from").equals("alice") && t.get("to").equals("mally"))
            .mapToInt(t -> (Integer) t.get("amount"))
            .sum();
        return new Lib.Result(String.valueOf(stolen),
            Lib.obj("controlled_iv", part1, "length_extension", part2, "stolen", stolen));
    }
}
