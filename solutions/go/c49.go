// Challenge 49 — CBC-MAC Message Forgery.
//
// CBC-MAC is the last block of a CBC encryption. Two classic mistakes:
//  1. letting the sender choose the IV — it gives full control over the first message block;
//  2. MACing variable-length messages — a MAC is a valid "IV" for continuing with another message.
package main

import (
	"bytes"
	"encoding/hex"
	"strconv"
	"strings"
	"unicode"
)

var key49 = newRng(49).bytes(16)

// Transfer49 is one money transfer understood by the protocol 2 server.
type Transfer49 struct {
	From   string `json:"from"`
	To     string `json:"to"`
	Amount int    `json:"amount"`
}

func cbcMac49(message, iv []byte) []byte {
	ct := cbcEncrypt(key49, iv, pkcs7Pad(message, 16))
	return ct[len(ct)-16:]
}

// allRunes reports whether s is non-empty and every character satisfies ok.
func allRunes(s string, ok func(rune) bool) bool {
	return s != "" && strings.IndexFunc(s, func(r rune) bool { return !ok(r) }) < 0
}

// parseTransfers49 is the protocol 2 server: from=X&tx_list=to:amount;to:amount.
// Malformed entries are skipped.
func parseTransfers49(message []byte) []Transfer49 {
	text := latin1(message)
	sender := strings.TrimPrefix(strings.Split(text, "&")[0], "from=")
	_, list, _ := strings.Cut(text, "tx_list=")
	out := []Transfer49{}
	for _, entry := range strings.Split(list, ";") {
		to, amount, _ := strings.Cut(entry, ":")
		isAlnum := func(r rune) bool { return unicode.IsLetter(r) || unicode.IsNumber(r) }
		isDigit := func(r rune) bool { return r >= '0' && r <= '9' }
		if allRunes(to, isAlnum) && allRunes(amount, isDigit) {
			n, err := strconv.Atoi(amount)
			check(err)
			out = append(out, Transfer49{sender, to, n})
		}
	}
	return out
}

func solve49() (string, M) {
	rng := newRng(4949)

	// --- Protocol 1: message || IV || MAC, the client picks the IV.
	// The attacker can get this signed, because it only moves the attacker's own money.
	mine := []byte("from=mally&to=mally&amount=1000000")
	iv := rng.bytes(16)
	mac := cbcMac49(mine, iv)
	// Change the first block and compensate in the IV: block0 XOR IV stays the same.
	forged := []byte("from=alice&to=mally&amount=1000000")
	forgedIV := xorRepeat(iv, xorRepeat(mine[:16], forged[:16]))
	accepted1 := bytes.Equal(cbcMac49(forged, forgedIV), mac)
	part1 := M{
		"signed": string(mine), "iv": hex.EncodeToString(iv), "mac": hex.EncodeToString(mac),
		"forged": string(forged), "forged_iv": hex.EncodeToString(forgedIV),
		"accepted": accepted1,
	}

	// --- Protocol 2: message || MAC, fixed zero IV, a list of transfers.
	zero := make([]byte, 16)
	captured := []byte("from=alice&tx_list=bob:10;carol:25")
	capturedMac := cbcMac49(captured, zero)
	// A second message the attacker can get signed for its own account.
	extra := []byte("from=mally&tx_list=mally:1;mally:1000000")
	extraMac := cbcMac49(extra, zero)
	// Continue the victim's CBC chain: its MAC plays the role of the IV for our message.
	forged2 := append(pkcs7Pad(captured, 16), xorRepeat(extra[:16], capturedMac)...)
	forged2 = append(forged2, extra[16:]...)
	transfers := parseTransfers49(forged2)
	part2 := M{
		"captured": string(captured), "captured_mac": hex.EncodeToString(capturedMac),
		"extra": string(extra), "extra_mac": hex.EncodeToString(extraMac),
		"forged_blocks": hexBlocks(forged2),
		"forged_mac":    hex.EncodeToString(extraMac),
		"accepted":      bytes.Equal(cbcMac49(forged2, zero), extraMac),
		"transfers":     transfers,
	}

	stolen := 0
	if accepted1 {
		stolen = 1000000
	}
	for _, t := range transfers {
		if t.From == "alice" && t.To == "mally" {
			stolen += t.Amount
		}
	}
	return strconv.Itoa(stolen), M{"controlled_iv": part1, "length_extension": part2, "stolen": stolen}
}
