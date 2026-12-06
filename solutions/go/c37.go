// Challenge 37 — Break SRP with a zero key.
//
// The server computes S = (A * v^u)^b mod N. If the client sends A = 0 (or any multiple of N),
// S is 0 no matter what the password is, so the client can compute the proof without knowing it.
package main

import (
	"encoding/hex"
	"fmt"
	"math/big"
)

const password37 = "correct horse battery staple"

func solve37() (string, M) {
	rng := newRng(37)
	server := newSRPServer(rng, []byte(password37))
	var cases []M
	accepted := 0
	for i, name := range []string{"0", "N", "2N"} {
		bigA := new(big.Int).Mul(big.NewInt(int64(i)), srpN)
		salt, _ := server.hello(bigA)
		proof := hmacSHA256(sha256Sum(dec(new(big.Int))), salt) // we know S will be 0
		ok := server.check(proof)
		if ok {
			accepted++
		}
		cases = append(cases, M{"A": name, "server_s": hexnum(server.s), "proof": hex.EncodeToString(proof), "ok": ok})
	}
	return fmt.Sprintf("%d/%d", accepted, len(cases)), M{"cases": cases}
}
