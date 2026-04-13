// Package transport demultiplexes raw IF-SEND / IF-RECV payloads by
// ProtocolID. See doc.go for the spec anchor.
package transport

import "fmt"

// ProtocolHandler produces the response body for an IF-SEND or
// IF-RECV on a given ComID. A non-nil response slice is the payload
// of the next IF-RECV reply. A nil slice means no response should be
// queued.
type ProtocolHandler func(comID uint16, payload []byte) ([]byte, error)

// Dispatcher routes ProtocolID → ProtocolHandler.
type Dispatcher struct {
	handlers map[uint8]ProtocolHandler
}

// NewDispatcher returns an empty dispatcher.
func NewDispatcher() *Dispatcher {
	return &Dispatcher{handlers: make(map[uint8]ProtocolHandler)}
}

// Register installs h for ProtocolID p. Register overwrites any
// existing handler for that protocol.
func (d *Dispatcher) Register(p uint8, h ProtocolHandler) {
	d.handlers[p] = h
}

// Has reports whether a handler is registered for p.
func (d *Dispatcher) Has(p uint8) bool {
	_, ok := d.handlers[p]
	return ok
}

// Dispatch forwards the envelope body to the handler registered for
// proto. It returns an *UnknownProtocolError when no handler exists.
func (d *Dispatcher) Dispatch(proto uint8, comID uint16, payload []byte) ([]byte, error) {
	h, ok := d.handlers[proto]
	if !ok {
		return nil, &UnknownProtocolError{ProtocolID: proto}
	}
	return h(comID, payload)
}

// UnknownProtocolError is returned by Dispatch when the ProtocolID
// has no handler.
type UnknownProtocolError struct {
	ProtocolID uint8
}

// Error implements the error interface.
func (e *UnknownProtocolError) Error() string {
	return fmt.Sprintf("transport: no handler for ProtocolID 0x%02X", e.ProtocolID)
}
