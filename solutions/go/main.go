// Runs one challenge: .build/go/cryptopals <number>.
//
// Prints a JSON trace to stdout: {challenge, language, answer, elapsed_us, data}.
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"time"
)

// solvers is indexed by challenge number minus one; nil marks a challenge that is not solved.
var solvers = []func() (string, M){
	solve01, solve02, solve03, solve04, solve05, solve06, solve07, solve08,
	solve09, solve10, solve11, solve12, solve13, solve14, solve15, solve16,
	solve17, solve18, solve19, solve20, solve21, solve22, solve23, solve24,
	solve25, solve26, solve27, solve28, solve29, solve30, solve31, solve32,
	solve33, solve34, solve35, solve36, solve37, solve38, solve39, solve40,
	solve41, solve42, solve43, solve44, solve45, solve46, solve47, solve48,
	solve49, solve50, solve51, solve52, solve53, solve54, solve55, nil,
	solve57, solve58, solve59, nil, solve61,
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: cryptopals <challenge number>")
		os.Exit(2)
	}
	n, err := strconv.Atoi(os.Args[1])
	if err != nil || n < 1 || n > len(solvers) || solvers[n-1] == nil {
		fmt.Fprintln(os.Stderr, "unknown challenge:", os.Args[1])
		os.Exit(2)
	}
	start := time.Now()
	answer, data := solvers[n-1]()
	elapsed := time.Since(start).Microseconds()
	check(json.NewEncoder(os.Stdout).Encode(M{
		"challenge": n, "language": "go", "answer": answer,
		"elapsed_us": elapsed, "data": data,
	}))
}
