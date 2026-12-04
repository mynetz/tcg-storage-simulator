package tper

import (
	"io"

	"github.com/open-source-firmware/go-tcg-storage/pkg/core/method"
)

// maxRandomCount is the most bytes that Random returns at a time: the
// count that Pyrite requires the TPer to support.
const maxRandomCount = 32 // Ref: Pyrite SSC v2.01 §4.2.9.1

// randomMethod runs Random on the SP, which returns random bytes.
//
// Parameters:
//   - c: the call, which the session may invoke.
//
// Returns the tokens of the response, or an error of go-tcg-storage's
// encoder, which would be a bug.
//
// Random takes the Count of bytes, which the TPer supports up to 32, as
// Pyrite requires. It fails with INVALID_PARAMETER for a larger Count, a
// Count that is no uinteger, and any further parameter: BufferOut, which
// Pyrite does not require, is unsupported. If the random source of the
// front end fails, Random fails with TPER_MALFUNCTION.
//
// The caller holds t.mu.
//
// Ref: Core Spec §5.1.5.12; §5.6.4.1 "Random"; Pyrite SSC v2.01 §4.2.9.1.
// TCG Storage Opal Family Test Cases v1.02, SPF-15.
func (t *TPer) randomMethod(c call) ([]byte, error) {
	if len(c.params) != 1 {
		return methodResponse(method.StatusInvalidParameter)
	}
	count, isUint := c.params[0].(uint64)
	if !isUint || count > maxRandomCount {
		return methodResponse(method.StatusInvalidParameter)
	}
	b := make([]byte, count)
	if _, err := io.ReadFull(t.random, b); err != nil {
		return methodResponse(method.StatusTPerMalfunction)
	}
	r := method.NewMethodResponse()
	r.Bytes(b)
	return methodResult(r)
}
