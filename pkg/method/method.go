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

	// InvokingUID is the UID from the Call token (the row, table or
	// SP being addressed).
	InvokingUID uid.UID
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

// ForEach calls fn for every registered (invoking, method, handler)
// triple. It is used by MergeRegistry to transfer handlers between
// registries.
func (r *Registry) ForEach(fn func(invoking, method uid.UID, h Handler)) {
	for k, h := range r.handlers {
		fn(k.Invoking, k.Method, h)
	}
}

// Lookup returns the handler for (invoking, method). If no exact
// match exists, a wildcard entry keyed by (Null, method) is tried —
// this covers table/row methods like Get/Set/Next that apply to any
// InvokingUID.
func (r *Registry) Lookup(invoking, method uid.UID) Handler {
	if h, ok := r.handlers[methodKey{Invoking: invoking, Method: method}]; ok {
		return h
	}
	return r.handlers[methodKey{Invoking: uid.Null, Method: method}]
}
