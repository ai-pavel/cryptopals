// Challenge 41 — Implement unpadded message recovery oracle.
//
// Textbook RSA is multiplicative: Enc(a) * Enc(b) = Enc(a * b). Multiplying a captured ciphertext
// by Enc(S) gives a different ciphertext whose decryption is the original plaintext times S.
package main

import (
	"errors"
	"math/big"
)

const message41 = "{ time: 1356304276, social: '555-55-5555' }"

// Server41 decrypts anything once; it remembers hashes of what it has already seen.
type Server41 struct {
	key  RSAKey
	seen map[string]bool
}

func (srv *Server41) decrypt(c *big.Int) (*big.Int, error) {
	tag := string(sha1(toBytes(c)))
	if srv.seen[tag] {
		return nil, errors.New("replay")
	}
	srv.seen[tag] = true
	return rsaDecrypt(srv.key, c), nil
}

func solve41() (string, M) {
	rng := newRng(41)
	key := rsaKeygen(rng, 256)
	n, e := key.n, key.e
	server := &Server41{key, map[string]bool{}}
	c := modpow(fromBytes([]byte(message41)), e, n)
	_, err := server.decrypt(c) // the legitimate user already sent it
	check(err)

	_, err = server.decrypt(c)
	rejected := err != nil

	s := add(two, randBelow(rng, sub(n, two)))
	cBlinded := mulmod(modpow(s, e, n), c, n)
	pBlinded, err := server.decrypt(cBlinded)
	check(err)
	recovered := string(toBytes(mulmod(pBlinded, invmod(s, n), n)))

	return recovered, M{
		"n": hexnum(n), "e": e, "c": hexnum(c),
		"replay_rejected": rejected,
		"s":               hexnum(s),
		"c_blinded":       hexnum(cBlinded),
		"p_blinded":       hexnum(pBlinded),
		"recovered":       recovered,
	}
}
