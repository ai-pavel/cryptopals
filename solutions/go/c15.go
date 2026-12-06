// Challenge 15 — PKCS#7 padding validation.
package main

import "encoding/hex"

var cases15 = []string{
	"ICE ICE BABY\x04\x04\x04\x04",
	"ICE ICE BABY\x05\x05\x05\x05",
	"ICE ICE BABY\x01\x02\x03\x04",
	"YELLOW SUBMARINE\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10\x10", // a whole block of padding is valid
	"ICE ICE BABY!!!\x01",
	"ICE ICE BABY\x00\x00\x00\x00", // zero is never a valid padding byte
	"ICE ICE BABY\x04\x04\x04",     // not a multiple of the block size
}

func solve15() (string, M) {
	var steps []M
	for _, c := range cases15 {
		step := M{"input": hex.EncodeToString([]byte(c)), "valid": true, "reason": "ok"}
		stripped, err := pkcs7Unpad([]byte(c), 16)
		if err != nil {
			step["valid"], step["reason"] = false, err.Error()
		}
		step["stripped"] = string(stripped)
		steps = append(steps, step)
	}
	return steps[0]["stripped"].(string), M{"steps": steps}
}
