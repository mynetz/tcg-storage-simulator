package server_test

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/internal/server"
	"github.com/mynetz/tcg-storage-simulator/internal/tper"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core"
	"github.com/open-source-firmware/go-tcg-storage/pkg/core/feature"
	"github.com/open-source-firmware/go-tcg-storage/pkg/drive"
)

// The tests in this file are the gates of the steps in docs/roadmap.md, in
// Go: go-tcg-storage opens the emulator by the path of its socket, as its
// command-line tools do, and drives a Pyrite SSC 2.01 drive.

// serve serves a new TPer on a UNIX socket until the test ends.
//
// Parameters:
//   - t: the test.
//
// Returns the path of the socket.
//
// The socket lives in a directory of its own with a short name, because
// the path of a UNIX socket is limited to about 100 bytes.
func serve(t *testing.T) string {
	t.Helper()
	tp, err := tper.New(tper.Pyrite())
	if err != nil {
		t.Fatalf("tper.New: %v", err)
	}
	dir, err := os.MkdirTemp("", "tper")
	if err != nil {
		t.Fatalf("MkdirTemp: %v", err)
	}
	path := filepath.Join(dir, "s")
	l, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	s := server.New(tp, slog.New(slog.NewTextHandler(t.Output(), nil)))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
		_ = os.RemoveAll(dir)
	})
	return path
}

// TestGoTCGStorageSocket opens the emulator with core.NewCore and checks
// what go-tcg-storage finds: the identity of its socket drive, the four
// descriptors Pyrite SSC 2.01 requires and nothing else, and the security
// protocols every SSC requires, which the socket drive lists itself.
//
// Ref: Pyrite SSC v2.01 §3.1.1, Tables 3–7; §3.3.2.
func TestGoTCGStorageSocket(t *testing.T) {
	c, err := core.NewCore(serve(t))
	if err != nil {
		t.Fatalf("core.NewCore: %v", err)
	}
	defer func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	if want := (drive.Identity{Protocol: "Socket", Model: "TPer emulator"}); *c.Identity != want {
		t.Errorf("Identity = %+v, want %+v", *c.Identity, want)
	}

	want := core.Level0Discovery{
		MinorVersion: 1,
		TPer:         &feature.TPer{SyncSupported: true, StreamingSupported: true},
		Locking:      &feature.Locking{LockingSupported: true},
		PyriteV2: &feature.PyriteV2{
			CommonSSC: feature.CommonSSC{BaseComID: 0x1000, NumComID: 1},
		},
		DataRemoval: &feature.DataRemoval{
			SupportedMechanisms: feature.DataRemovalOverwriteDataErase,
		},
	}
	// Compare field by field, so a failure names the feature.
	got, w := reflect.ValueOf(*c.Level0Discovery), reflect.ValueOf(want)
	for i := 0; i < got.NumField(); i++ {
		if g, f := got.Field(i).Interface(), w.Field(i).Interface(); !reflect.DeepEqual(g, f) {
			t.Errorf("%s = %+v, want %+v", got.Type().Field(i).Name, g, f)
		}
	}

	protos, err := drive.SecurityProtocols(c.DriveIntf)
	if err != nil {
		t.Fatalf("drive.SecurityProtocols: %v", err)
	}
	wantProtos := []drive.SecurityProtocol{
		drive.SecurityProtocolInformation, drive.SecurityProtocolTCGManagement, drive.SecurityProtocolTCGTPer,
	}
	if !reflect.DeepEqual(protos, wantProtos) {
		t.Errorf("drive.SecurityProtocols = %v, want %v", protos, wantProtos)
	}
}

// TestGoTCGStorageSocketComIDManagement runs go-tcg-storage's ComID
// management over the socket, on the base ComID that Level 0 Discovery
// reports: the ComID is valid and its stack resets, and GET_COMID fails,
// as on drives without dynamic ComIDs.
//
// Ref: Core Spec §3.3.4.7.4, §3.3.4.7.5; Pyrite SSC v2.01 §3.2.2,
// §3.3.3, Table 4.
func TestGoTCGStorageSocketComIDManagement(t *testing.T) {
	c, err := core.NewCore(serve(t))
	if err != nil {
		t.Fatalf("core.NewCore: %v", err)
	}
	defer func() {
		if err := c.Close(); err != nil {
			t.Errorf("Close: %v", err)
		}
	}()

	base := core.ComID(c.PyriteV2.BaseComID)
	if valid, err := core.IsComIDValid(c.DriveIntf, base); err != nil || !valid {
		t.Errorf("core.IsComIDValid(0x%04x) = %t, %v, want true", base, valid, err)
	}
	if err := core.StackReset(c.DriveIntf, base); err != nil {
		t.Errorf("core.StackReset(0x%04x) = %v", base, err)
	}
	if _, err := core.GetComID(c.DriveIntf); err != drive.ErrNotSupported {
		t.Errorf("core.GetComID error = %v, want %v", err, drive.ErrNotSupported)
	}
}
