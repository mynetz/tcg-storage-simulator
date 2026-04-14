// Package method dispatches TCG method invocations to handlers. See
// doc.go for the spec anchor.
package method

import (
	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// StatusCode is an alias for tpertable.StatusCode to keep callers
// from importing two packages for the same type.
type StatusCode = tpertable.StatusCode

// Context carries per-invocation state to a method handler. The
// session layer populates it before calling into the method registry.
type Context struct {
	// SP is the Security Provider bound to the session, or nil for
	// ControlSession (Session Manager) methods.
	SP *tpertable.SP

	// Authed is the set of authorities authenticated in this session.
	Authed map[uid.UID]bool
}

// Handler processes one method invocation and returns result tokens
// (inside the StartList/EndList of the result) and a status code.
// The handler must not emit Call / EndOfData / status-list framing —
// the session layer does that.
type Handler func(ctx *Context, args []stream.Token) ([]stream.Token, StatusCode)

// Registry maps (InvokingUID, MethodUID) to a Handler.
//
// Reference: Core Spec §3.2.4 "Methods".
type Registry struct {
	handlers map[methodKey]Handler
}

type methodKey struct {
	Invoking uid.UID
	Method   uid.UID
}

// NewRegistry creates an empty Registry.
func NewRegistry() *Registry {
	return &Registry{handlers: make(map[methodKey]Handler)}
}

// Register installs h for the given (invoking, method) pair.
func (r *Registry) Register(invoking, method uid.UID, h Handler) {
	r.handlers[methodKey{Invoking: invoking, Method: method}] = h
}

// Lookup returns the handler for (invoking, method), or nil if none
// is registered.
func (r *Registry) Lookup(invoking, method uid.UID) Handler {
	return r.handlers[methodKey{Invoking: invoking, Method: method}]
}
