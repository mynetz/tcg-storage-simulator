package tpertable

import (
	"github.com/mynetz/tcg-storage-simulator/pkg/uid"
)

// TPer is the root container for all Security Providers in the
// simulator. It owns the SP index and exposes lookup methods.
type TPer struct {
	sps map[uid.UID]*SP
}

// NewTPer creates an empty TPer.
func NewTPer() *TPer {
	return &TPer{sps: make(map[uid.UID]*SP)}
}

// AddSP registers an SP with the TPer.
func (t *TPer) AddSP(sp *SP) {
	t.sps[sp.UID] = sp
}

// SP returns the SP with the given UID, or nil if not found.
func (t *TPer) SP(u uid.UID) *SP {
	return t.sps[u]
}

// SPByName returns the first SP whose Name matches, or nil.
func (t *TPer) SPByName(name string) *SP {
	for _, sp := range t.sps {
		if sp.Name == name {
			return sp
		}
	}
	return nil
}

// SPs returns all registered SPs in no guaranteed order.
func (t *TPer) SPs() []*SP {
	out := make([]*SP, 0, len(t.sps))
	for _, sp := range t.sps {
		out = append(out, sp)
	}
	return out
}

// ResetSP restores an SP to a factory-like state by clearing all
// rows in every Object table and zeroing every Byte table. The
// caller is responsible for re-populating preconfigured rows (see
// the Builder API).
func (t *TPer) ResetSP(u uid.UID) {
	sp := t.sps[u]
	if sp == nil {
		return
	}
	for _, ot := range sp.objectTables {
		ot.rows = make(map[uid.UID]Row)
		ot.rowOrder = nil
	}
	for _, bt := range sp.byteTables {
		for i := range bt.Data {
			bt.Data[i] = 0
		}
	}
}
