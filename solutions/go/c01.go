// Challenge 1 — Convert hex to base64 (the base64 encoder is written by hand).
package main

const input01 = "49276d206b696c6c696e6720796f757220627261696e206c696b65206120706f69736f" +
	"6e6f7573206d757368726f6f6d"
const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

func base64Encode(data []byte) string {
	var out []byte
	for i := 0; i < len(data); i += 3 {
		chunk := data[i:min(i+3, len(data))]
		n := 0 // 24 bits
		for j := 0; j < 3; j++ {
			n <<= 8
			if j < len(chunk) {
				n |= int(chunk[j])
			}
		}
		for j, shift := range []int{18, 12, 6, 0} {
			if j <= len(chunk) {
				out = append(out, alphabet[n>>shift&63])
			} else {
				out = append(out, '=') // padding
			}
		}
	}
	return string(out)
}

func solve01() (string, M) {
	b64 := base64Encode(unhex(input01))
	return b64, M{"input_hex": input01, "base64": b64}
}
