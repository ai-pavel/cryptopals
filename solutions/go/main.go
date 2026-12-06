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

var solvers = []func() (string, M){
	solve01, solve02, solve03, solve04, solve05, solve06, solve07, solve08,
	solve09, solve10, solve11, solve12, solve13, solve14, solve15, solve16,
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: cryptopals <challenge number>")
		os.Exit(2)
	}
	n, err := strconv.Atoi(os.Args[1])
	if err != nil || n < 1 || n > len(solvers) {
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
