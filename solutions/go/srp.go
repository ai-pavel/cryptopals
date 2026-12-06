// Secure Remote Password (SRP), shared by challenges 36 and 37.
//
// Integers are hashed as their decimal ASCII text, and a hash becomes an integer by reading its
// hex digest as a number.
package main

import (
	"bytes"
	"math/big"
	"slices"
)

var srpN, srpG, srpK = nistP, nistG, big.NewInt(3)

func hashInt(parts ...[]byte) *big.Int {
	return fromBytes(sha256Sum(slices.Concat(parts...)))
}

func dec(n *big.Int) []byte {
	return []byte(n.String())
}

// SRPServer stores a salt and a verifier v = g^x, never the password.
type SRPServer struct {
	rng                 *Rng
	salt                []byte
	v, bigA, b, bigB, s *big.Int
}

func newSRPServer(rng *Rng, password []byte) *SRPServer {
	salt := rng.bytes(16)
	return &SRPServer{rng: rng, salt: salt, v: modpow(srpG, hashInt(salt, password), srpN)}
}

// hello receives A and answers with the salt and B = k*v + g^b.
func (srv *SRPServer) hello(bigA *big.Int) ([]byte, *big.Int) {
	srv.bigA = bigA
	srv.b = randBelow(srv.rng, srpN)
	srv.bigB = new(big.Int).Mul(srpK, srv.v)
	srv.bigB.Add(srv.bigB, modpow(srpG, srv.b, srpN)).Mod(srv.bigB, srpN)
	return srv.salt, srv.bigB
}

func (srv *SRPServer) check(proof []byte) bool {
	u := hashInt(dec(srv.bigA), dec(srv.bigB))
	base := new(big.Int).Mul(srv.bigA, modpow(srv.v, u, srpN))
	srv.s = modpow(base, srv.b, srpN)
	return bytes.Equal(hmacSHA256(sha256Sum(dec(srv.s)), srv.salt), proof)
}

// clientProof is the honest client's side: it returns the HMAC it sends and the secret S it computed.
func clientProof(salt, password []byte, a, bigA, bigB *big.Int) ([]byte, *big.Int) {
	u := hashInt(dec(bigA), dec(bigB))
	x := hashInt(salt, password)
	base := new(big.Int).Mul(srpK, modpow(srpG, x, srpN))
	base.Sub(bigB, base).Mod(base, srpN)           // Mod keeps the base non-negative
	s := modpow(base, u.Mul(u, x).Add(u, a), srpN) // exponent a + u*x
	return hmacSHA256(sha256Sum(dec(s)), salt), s
}
