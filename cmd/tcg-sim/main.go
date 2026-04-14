// Command tcg-sim runs a Pyrite SSC 2.01 simulator that reads
// IF-SEND envelopes from stdin and writes IF-RECV envelopes to
// stdout. Each envelope is prefixed by a 4-byte big-endian length
// header so the caller can frame messages on the byte stream.
//
// Usage:
//
//	tcg-sim                     # stdio mode, random MSID
//	tcg-sim -msid "my-secret"   # stdio mode, explicit MSID
//
// The simulator exits cleanly on stdin EOF.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/mynetz/tcg-storage-simulator/pkg/simdrive"
	"github.com/mynetz/tcg-storage-simulator/pkg/simulator"
)

func main() {
	msid := flag.String("msid", "", "Manufacturing SID credential (default: random 32 bytes)")
	flag.Parse()

	var msidBytes []byte
	if *msid != "" {
		msidBytes = []byte(*msid)
	}

	sim, err := simdrive.NewPyrite(simdrive.PyriteConfig{MSID: msidBytes})
	if err != nil {
		fmt.Fprintf(os.Stderr, "tcg-sim: %v\n", err)
		os.Exit(1)
	}
	defer func() { _ = sim.Close() }()

	fmt.Fprintln(os.Stderr, "tcg-sim: Pyrite SSC 2.01 simulator ready (stdio mode)")

	// Read loop: 4-byte length prefix → envelope body → Write → Read
	// → 4-byte length prefix → response body.
	for {
		// Read the 4-byte length header from stdin.
		var lenBuf [4]byte
		if _, err := io.ReadFull(os.Stdin, lenBuf[:]); err != nil {
			if err == io.EOF || err == io.ErrUnexpectedEOF {
				break
			}
			fmt.Fprintf(os.Stderr, "tcg-sim: read length: %v\n", err)
			os.Exit(1)
		}
		msgLen := binary.BigEndian.Uint32(lenBuf[:])
		if msgLen > 1<<20 { // 1 MiB sanity limit
			fmt.Fprintf(os.Stderr, "tcg-sim: message too large: %d\n", msgLen)
			os.Exit(1)
		}

		// Read the envelope body.
		envelope := make([]byte, msgLen)
		if _, err := io.ReadFull(os.Stdin, envelope); err != nil {
			fmt.Fprintf(os.Stderr, "tcg-sim: read body: %v\n", err)
			os.Exit(1)
		}

		// Process: Write → Read.
		n, err := sim.Write(envelope)
		if err != nil {
			fmt.Fprintf(os.Stderr, "tcg-sim: Write: %v\n", err)
			continue
		}
		_ = n

		resp := make([]byte, 1<<16)
		rn, err := sim.Read(resp)
		if err != nil {
			// io.ErrShortBuffer: try bigger buffer.
			resp = make([]byte, 1<<20)
			rn, err = sim.Read(resp)
		}
		if err != nil {
			fmt.Fprintf(os.Stderr, "tcg-sim: Read: %v\n", err)
			continue
		}
		resp = resp[:rn]

		// Write length-prefixed response to stdout.
		binary.BigEndian.PutUint32(lenBuf[:], uint32(rn))
		if _, err := os.Stdout.Write(lenBuf[:]); err != nil {
			fmt.Fprintf(os.Stderr, "tcg-sim: write length: %v\n", err)
			os.Exit(1)
		}
		if _, err := os.Stdout.Write(resp); err != nil {
			fmt.Fprintf(os.Stderr, "tcg-sim: write body: %v\n", err)
			os.Exit(1)
		}
	}

	fmt.Fprintln(os.Stderr, "tcg-sim: stdin closed, exiting")
}

// Verify *simulator.Simulator satisfies io.ReadWriteCloser at compile
// time (the cmd doesn't use this directly but it documents the
// intent).
var _ io.ReadWriteCloser = (*simulator.Simulator)(nil)
