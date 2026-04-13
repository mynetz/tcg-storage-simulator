package transport_test

import (
	"errors"
	"testing"

	"github.com/mynetz/tcg-storage-simulator/pkg/transport"
)

func TestDispatch_Known(t *testing.T) {
	d := transport.NewDispatcher()
	called := false
	d.Register(0x42, func(c uint16, p []byte) ([]byte, error) {
		called = true
		if c != 0x0007 {
			t.Fatalf("comID=%#x", c)
		}
		return append([]byte{}, p...), nil
	})
	if !d.Has(0x42) {
		t.Fatal("Has reported false")
	}
	got, err := d.Dispatch(0x42, 0x0007, []byte{1, 2, 3})
	if err != nil {
		t.Fatalf("err=%v", err)
	}
	if !called {
		t.Fatal("handler not invoked")
	}
	if len(got) != 3 {
		t.Fatalf("len=%d", len(got))
	}
}

func TestDispatch_Unknown(t *testing.T) {
	d := transport.NewDispatcher()
	_, err := d.Dispatch(0xFF, 0, nil)
	var upe *transport.UnknownProtocolError
	if !errors.As(err, &upe) || upe.ProtocolID != 0xFF {
		t.Fatalf("err=%v", err)
	}
}
