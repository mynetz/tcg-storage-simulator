// Command tper-emu serves a simulated TCG Storage drive on a UNIX socket.
//
// It runs the simulator's TPer core behind the TPer socket protocol that
// go-tcg-storage defines in package tpersock. Front ends connect to the
// socket and forward the Security Send and Security Receive commands of
// their host. go-tcg-storage's command-line tools are such front ends:
// given the path of the socket in place of a device, they reach the
// simulated drive.
//
// Usage:
//
//	tper-emu --socket PATH
//
// For example:
//
//	tper-emu --socket /tmp/tper.sock &
//	tcgdiskstat /tmp/tper.sock
//	tcgsdiag /tmp/tper.sock
//
// The drive is a Pyrite SSC 2.01 drive in its factory state. Its state
// lives in memory while the process runs: front ends may disconnect and
// connect again, and restarting tper-emu is a power cycle. tper-emu serves
// one front end at a time, logs every request to standard error, and
// stops on SIGINT or SIGTERM, removing its socket.
package main

import (
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/mynetz/tcg-storage-simulator/internal/server"
	"github.com/mynetz/tcg-storage-simulator/internal/tper"
)

// main parses the command line and runs the emulator until a signal stops
// it.
//
// It exits with status 2 for a wrong command line, 1 if the emulator
// fails, and 0 after a signal.
func main() {
	socket := flag.String("socket", "", "`path` of the UNIX socket to listen on")
	flag.Usage = func() {
		// Usage output that cannot be written has nowhere else to go.
		_, _ = fmt.Fprintf(flag.CommandLine.Output(),
			"Usage: %s --socket PATH\n\nServes a simulated Pyrite SSC 2.01 drive on a UNIX socket.\n\n", os.Args[0])
		flag.PrintDefaults()
	}
	flag.Parse()
	if *socket == "" || flag.NArg() != 0 {
		flag.Usage()
		os.Exit(2)
	}

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := listenAndServe(ctx, *socket, log)
	stop()
	if err != nil {
		log.Error("tper-emu failed", "error", err)
		os.Exit(1)
	}
}

// listenAndServe serves a new drive on a UNIX socket until ctx is
// cancelled.
//
// Parameters:
//   - ctx: stops the emulator when it is cancelled.
//   - path: the path of the socket to create.
//   - log: receives a record for every connection and request.
//
// Returns nil once ctx is cancelled, or the error of creating the drive,
// of listening on path, or of accepting a connection.
//
// The socket is removed when the emulator stops. A socket left behind by
// an emulator that was killed makes listening fail; it is not removed
// here, because another emulator may still be serving it.
func listenAndServe(ctx context.Context, path string, log *slog.Logger) error {
	t, err := tper.New(tper.Pyrite(), rand.Reader)
	if err != nil {
		return err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		if errors.Is(err, syscall.EADDRINUSE) {
			return fmt.Errorf("%w; remove %s if no emulator serves it", err, path)
		}
		return err
	}
	log.Info("serving a Pyrite SSC 2.01 drive", "socket", path)
	err = server.New(t, log).Serve(ctx, l)
	log.Info("stopped", "socket", path)
	return err
}
