// A simulated Diffie–Hellman "echo" protocol, shared by challenges 34 and 35.
//
// Nothing goes over a network: the parties are objects and the attacker sits between their calls.
package main

import (
	"crypto/aes"
	"math/big"
)

func sessionKey(s *big.Int) []byte {
	return sha1(toBytes(s))[:16]
}

// seal is AES-CBC under the key derived from s, with a fresh IV appended.
func seal(rng *Rng, s *big.Int, message []byte) []byte {
	iv := rng.bytes(16)
	return append(cbcEncrypt(sessionKey(s), iv, pkcs7Pad(message, aes.BlockSize)), iv...)
}

// openSealed decrypts a packet; it panics if the key is wrong (the padding will be invalid).
func openSealed(s *big.Int, packet []byte) []byte {
	body, iv := packet[:len(packet)-16], packet[len(packet)-16:]
	return mustUnpad(cbcDecrypt(sessionKey(s), iv, body))
}

// Party is one side of the exchange.
type Party struct {
	rng          *Rng
	p, secret, s *big.Int
}

func (party *Party) keygen(p, g *big.Int) *big.Int {
	party.p = p
	party.secret = randBelow(party.rng, p)
	return modpow(g, party.secret, p)
}

func (party *Party) finish(otherPublic *big.Int) {
	party.s = modpow(otherPublic, party.secret, party.p)
}
