// A simulated server with a timing leak, shared by challenges 31 and 32.
//
// Instead of a real web server and real sleeping, the server reports how long the request "took" on
// a virtual clock: a fixed cost, a delay per compared byte, and random jitter. The attack code is
// the same as against a real server, but the run is instant and identical in every language.
package main

const (
	baseUS   = 1000 // fixed cost of a request, microseconds
	jitterUS = 2000 // network and scheduling noise: uniform 0..jitterUS
)

type Server struct {
	rng      *Rng
	delayUS  int
	expected []byte // the valid signature, never sent to the client
	requests int
	clockUS  int // total virtual time spent waiting for answers
}

func newServer(seed uint32, delayUS int, file []byte) *Server {
	rng := newRng(seed)
	return &Server{rng: rng, delayUS: delayUS, expected: hmacSHA1(rng.bytes(16), file)}
}

// request returns (HTTP 200?, elapsed microseconds). The comparison stops at the first wrong byte.
func (s *Server) request(signature []byte) (ok bool, elapsed int) {
	s.requests++
	elapsed = baseUS + s.rng.randint(0, jitterUS)
	ok = true
	for i := 0; i < min(len(s.expected), len(signature)); i++ {
		elapsed += s.delayUS // the "sleep" after each byte comparison
		if s.expected[i] != signature[i] {
			ok = false
			break
		}
	}
	s.clockUS += elapsed
	return ok, elapsed
}

// timingAttack recovers the signature byte by byte: the right byte makes the request slower.
//
// Each candidate is timed `rounds` times and the totals are compared. For the last byte timing
// says nothing (right and wrong guesses compare all 20 bytes), so the HTTP status decides.
func timingAttack(server *Server, rounds int) ([]byte, []M) {
	known := make([]byte, 20)
	var steps []M
	for pos := range known {
		totals := make([]int, 256)
		best, accepted := 0, -1
		for guess := range totals {
			known[pos] = byte(guess)
			for r := 0; r < rounds; r++ {
				ok, elapsed := server.request(known)
				totals[guess] += elapsed
				if ok && accepted < 0 {
					accepted = guess
				}
			}
			if totals[guess] > totals[best] { // slowest; ties go to the smaller byte
				best = guess
			}
		}
		if accepted >= 0 {
			best = accepted
		}
		runnerUp := -1
		for guess, total := range totals {
			if guess != best && total > runnerUp {
				runnerUp = total
			}
		}
		known[pos] = byte(best)
		steps = append(steps, M{"pos": pos, "byte": best, "total_us": totals[best],
			"margin_us": totals[best] - runnerUp, "totals": totals})
	}
	return known, steps
}
