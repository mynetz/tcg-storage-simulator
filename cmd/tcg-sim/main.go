// Command tcg-sim is a stand-alone server that forwards framed
// envelopes to a single in-memory simulator.Simulator. It is a
// placeholder at this stage; the full Unix-socket server arrives in
// milestone M9 of Phase 1.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "tcg-sim: not yet implemented (Phase 1 / M9)")
	os.Exit(1)
}
