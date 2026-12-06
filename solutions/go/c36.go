// Challenge 36 — Implement Secure Remote Password (SRP).
//
// The server proves nothing about the password it does not already store, and an eavesdropper sees
// only values that do not allow an offline guess. Both sides must arrive at the same secret S.
package main

import "encoding/hex"

const (
	email36    = "alice@example.com"
	password36 = "correct horse battery staple"
)

func login36(rng *Rng, server *SRPServer, password string) M {
	a := randBelow(rng, srpN)
	bigA := modpow(srpG, a, srpN)
	salt, bigB := server.hello(bigA)
	proof, s := clientProof(salt, []byte(password), a, bigA, bigB)
	ok := server.check(proof)
	return M{"A": hexnum(bigA), "B": hexnum(bigB), "salt": hex.EncodeToString(salt),
		"proof": hex.EncodeToString(proof), "client_s": hexnum(s), "server_s": hexnum(server.s), "ok": ok}
}

func solve36() (string, M) {
	rng := newRng(36)
	server := newSRPServer(rng, []byte(password36))
	good := login36(rng, server, password36)
	bad := login36(rng, server, "wrong password")
	answer := "FAIL"
	if good["ok"] == true && bad["ok"] == false {
		answer = "OK"
	}
	return answer, M{
		"email":    email36,
		"verifier": hexnum(server.v),
		"good":     good,
		"bad":      bad,
	}
}
