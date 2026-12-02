package main

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// socketPath returns the path for a socket in a new directory with a
// short name, because the path of a UNIX socket is limited to about 100
// bytes.
func socketPath(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "tper")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "s")
}

// TestListenAndServe runs the emulator, opens it as go-tcg-storage's
// tools do, stops it and expects the socket to be gone.
func TestListenAndServe(t *testing.T) {
	path := socketPath(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	log := slog.New(slog.NewTextHandler(t.Output(), nil))
	go func() { done <- listenAndServe(ctx, path, log) }()

	// Wait for the socket to appear.
	deadline := time.Now().Add(10 * time.Second)
	for {
		if fi, err := os.Stat(path); err == nil && fi.Mode().Type() == os.ModeSocket {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the socket did not appear")
		}
		time.Sleep(10 * time.Millisecond)
	}

	d, err := drive.Open(path)
	if err != nil {
		t.Fatalf("drive.Open: %v", err)
	}
	if err := d.Close(); err != nil {
		t.Errorf("Close: %v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Errorf("listenAndServe = %v, want nil", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("listenAndServe did not return after the context was cancelled")
	}
	if _, err := os.Stat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket after stopping: %v, want it removed", err)
	}
}

// TestListenAndServeInUse checks that the emulator refuses a socket that
// another process serves, and says how to clean up a stale one.
func TestListenAndServeInUse(t *testing.T) {
	path := socketPath(t)
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	t.Cleanup(func() { _ = l.Close() })

	err = listenAndServe(context.Background(), path, slog.New(slog.DiscardHandler))
	if err == nil || !strings.Contains(err.Error(), "remove "+path) {
		t.Errorf("listenAndServe = %v, want an error that names the socket to remove", err)
	}
}
