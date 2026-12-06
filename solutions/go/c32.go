// Challenge 32 — Break HMAC-SHA1 with a slightly less artificial timing leak.
//
// With a 0.5 ms delay the signal is smaller than the jitter, so one measurement per candidate is
// not enough. Repeating each measurement and comparing the totals averages the noise away.
package main

import "encoding/hex"

const (
	file32    = "foo"
	delayUS32 = 500
	rounds32  = 80
)

func solve32() (string, M) {
	// First show that the challenge 31 method (a single measurement) now fails.
	naiveServer := newServer(32, delayUS32, []byte(file32))
	naive, _ := timingAttack(naiveServer, 1)
	naiveOK, _ := naiveServer.request(naive)
	naivePrefix := 0
	for naivePrefix < 20 && naive[naivePrefix] == naiveServer.expected[naivePrefix] {
		naivePrefix++
	}

	server := newServer(32, delayUS32, []byte(file32))
	signature, steps := timingAttack(server, rounds32)
	ok, _ := server.request(signature)
	return hex.EncodeToString(signature), M{
		"file":        file32,
		"delay_us":    delayUS32,
		"jitter_us":   jitterUS,
		"naive":       M{"rounds": 1, "accepted": naiveOK, "correct_bytes": naivePrefix},
		"rounds":      rounds32,
		"steps":       steps,
		"requests":    server.requests,
		"real_time_s": server.clockUS / 1_000_000,
		"signature":   hex.EncodeToString(signature),
		"accepted":    ok,
	}
}
