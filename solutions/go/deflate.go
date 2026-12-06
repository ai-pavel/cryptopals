// A small DEFLATE compressor (RFC 1951, one block with fixed Huffman codes), written by hand.
//
// Every language's standard zlib produces slightly different output, so challenge 51 uses this
// implementation instead: the compressed length is then the same everywhere.
// Its output is a valid raw DEFLATE stream that any inflater can read.
package main

var (
	lengthBase = []int{3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
		163, 195, 227, 258}
	lengthExtra = []int{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0}
	distBase    = []int{1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537, 2049,
		3073, 4097, 6145, 8193, 12289, 16385, 24577}
	distExtra = []int{0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13}
)

type bitWriter struct {
	out    []byte
	acc, n int
}

// bits appends count bits, least significant first (how DEFLATE packs extra bits).
func (w *bitWriter) bits(value, count int) {
	w.acc |= value << w.n
	w.n += count
	for ; w.n >= 8; w.n -= 8 {
		w.out = append(w.out, byte(w.acc))
		w.acc >>= 8
	}
}

// code appends a Huffman code, most significant bit first.
func (w *bitWriter) code(value, count int) {
	for i := count - 1; i >= 0; i-- {
		w.bits(value>>i&1, 1)
	}
}

// symbol appends a literal/length symbol in the fixed Huffman code.
func (w *bitWriter) symbol(sym int) {
	switch {
	case sym < 144:
		w.code(0x30+sym, 8)
	case sym < 256:
		w.code(0x190+sym-144, 9)
	case sym < 280:
		w.code(sym-256, 7)
	default:
		w.code(0xC0+sym-280, 8)
	}
}

func (w *bitWriter) finish() []byte {
	if w.n > 0 {
		w.out = append(w.out, byte(w.acc))
	}
	return w.out
}

// findBase is the index of the last base that does not exceed value.
func findBase(base []int, value int) int {
	i := len(base) - 1
	for base[i] > value {
		i--
	}
	return i
}

func deflate(data []byte) []byte {
	w := &bitWriter{}
	w.bits(1, 1)                // last block
	w.bits(1, 2)                // fixed Huffman codes
	seen := map[[3]byte][]int{} // 3-byte sequence -> positions where it occurred, oldest first
	n := len(data)
	for i := 0; i < n; {
		bestLen, bestDist := 0, 0
		if i+3 <= n {
			candidates := seen[[3]byte(data[i:])]
			for c := len(candidates) - 1; c >= 0; c-- { // nearest candidates first
				j, length := candidates[c], 3
				for length < 258 && i+length < n && data[j+length] == data[i+length] {
					length++
				}
				if length > bestLen { // a tie keeps the nearer match
					bestLen, bestDist = length, i-j
				}
			}
		}
		step := 1
		if bestLen > 0 {
			li := findBase(lengthBase, bestLen)
			w.symbol(257 + li)
			w.bits(bestLen-lengthBase[li], lengthExtra[li])
			di := findBase(distBase, bestDist)
			w.code(di, 5)
			w.bits(bestDist-distBase[di], distExtra[di])
			step = bestLen
		} else {
			w.symbol(int(data[i]))
		}
		for k := i; k < i+step && k+3 <= n; k++ { // index every position we pass
			key := [3]byte(data[k:])
			seen[key] = append(seen[key], k)
		}
		i += step
	}
	w.symbol(256) // end of block
	return w.finish()
}
