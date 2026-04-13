package stream

import "fmt"

// AsUint returns the value of an integer atom as uint64.
//
// AsUint returns an error when:
//   - Kind is not KindInteger,
//   - the atom is signed and negative,
//   - the payload is wider than eight bytes.
func (t Token) AsUint() (uint64, error) {
	if t.Kind != KindInteger {
		return 0, fmt.Errorf("stream: AsUint on token of kind %s", t.Kind)
	}
	if len(t.Data) == 0 {
		return 0, fmt.Errorf("stream: AsUint on zero-length integer atom")
	}
	if len(t.Data) > 8 {
		return 0, fmt.Errorf("stream: AsUint: integer atom of %d bytes exceeds uint64 range", len(t.Data))
	}
	if t.Signed && t.Data[0]&0x80 != 0 {
		return 0, fmt.Errorf("stream: AsUint on negative signed integer")
	}
	var v uint64
	for _, b := range t.Data {
		v = (v << 8) | uint64(b)
	}
	return v, nil
}

// AsInt returns the value of an integer atom as int64.
//
// AsInt returns an error when Kind is not KindInteger or the atom
// payload does not fit int64 (nine or more bytes of significant
// magnitude).
func (t Token) AsInt() (int64, error) {
	if t.Kind != KindInteger {
		return 0, fmt.Errorf("stream: AsInt on token of kind %s", t.Kind)
	}
	if len(t.Data) == 0 {
		return 0, fmt.Errorf("stream: AsInt on zero-length integer atom")
	}
	if len(t.Data) > 8 {
		return 0, fmt.Errorf("stream: AsInt: integer atom of %d bytes exceeds int64 range", len(t.Data))
	}
	var u uint64
	// Sign-extend on the first byte when the atom is signed and
	// negative; otherwise zero-extend.
	if t.Signed && t.Data[0]&0x80 != 0 {
		u = ^uint64(0)
	}
	for _, b := range t.Data {
		u = (u << 8) | uint64(b)
	}
	return int64(u), nil
}
