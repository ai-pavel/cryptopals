// Challenge 31 — Implement and break HMAC-SHA1 with an artificial timing leak.
//
// The server compares the signature byte by byte and pauses 50 ms after each byte. A request with
// one more correct byte takes 50 ms longer, so the signature can be guessed one byte at a time.
package main

import "encoding/hex"

const (
	file31    = "foo"
	delayUS31 = 50_000
)

func solve31() (string, M) {
	server := newServer(31, delayUS31, []byte(file31))
	signature, steps := timingAttack(server, 1)
	ok, _ := server.request(signature)
	return hex.EncodeToString(signature), M{
		"file":      file31,
		"delay_us":  delayUS31,
		"rounds":    1,
		"steps":     steps,
		"requests":  server.requests,
		"signature": hex.EncodeToString(signature),
		"accepted":  ok,
		// What the same attack would cost against a real server that really sleeps.
		"real_time_s": server.clockUS / 1_000_000,
	}
}
