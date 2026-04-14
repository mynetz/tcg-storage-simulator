// Package crypto implements the Crypto Template method handlers.
// See doc.go for the spec anchor.
package crypto

import (
	"crypto/rand"

	"github.com/mynetz/tcg-storage-simulator/pkg/method"
	"github.com/mynetz/tcg-storage-simulator/pkg/stream"
	"github.com/mynetz/tcg-storage-simulator/pkg/tpertable"
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// Register installs the Crypto Template method handlers into reg.
// For Pyrite only Random is required; others arrive with Opal.
//
// Reference: Core Spec §5.6.4.
func Register(reg *method.Registry) {
	reg.Register(uid.ThisSP, uid.MethodRandom, handleRandom)
}

// handleRandom generates Count random bytes.
//
// Signature: ThisSP.Random[ Count = uint ]
//         => [ Result = bytes ]
//
// Reference: Core Spec §5.6.4.1 "Random (SP Method)".
func handleRandom(_ *method.Context, args []stream.Token) ([]stream.Token, method.StatusCode) {
	count := 32 // default
	if len(args) > 0 && args[0].Kind == stream.KindInteger {
		v, err := args[0].AsUint()
		if err == nil && v > 0 && v <= 1024 {
			count = int(v)
		}
	}

	buf := make([]byte, count)
	if _, err := rand.Read(buf); err != nil {
		return nil, tpertable.StatusTPerMalfunction
	}

	return []stream.Token{
		{Kind: stream.KindBytes, Data: buf},
	}, tpertable.StatusSuccess
}
