package compacket

import "fmt"

// Layer identifies which framing layer reported an error.
type Layer uint8

// Layers.
const (
	LayerComPacket Layer = iota + 1
	LayerPacket
	LayerSubPacket
)

// String renders a Layer for diagnostics.
func (l Layer) String() string {
	switch l {
	case LayerComPacket:
		return "ComPacket"
	case LayerPacket:
		return "Packet"
	case LayerSubPacket:
		return "SubPacket"
	default:
		return "Unknown"
	}
}

// HeaderError is returned when a framing unit cannot be parsed.
// Unmarshal* functions never panic; they return *HeaderError.
type HeaderError struct {
	Layer  Layer
	Reason string
	Need   int
	Got    int
}

func (e *HeaderError) Error() string {
	return fmt.Sprintf("compacket: %s %s (need %d, got %d)", e.Layer, e.Reason, e.Need, e.Got)
}
