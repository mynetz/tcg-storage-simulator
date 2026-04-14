// Package simdrive provides convenience constructors that create a
// fully-configured Simulator for a given SSC. Host-side code can use
// the returned *simulator.Simulator directly via io.Reader / io.Writer,
// or a thin adapter wrapping it as drive.DriveIntf from
// github.com/open-source-firmware/go-tcg-storage can be layered on top.
package simdrive

import (
	"github.com/mynetz/tcg-storage-simulator/pkg/session"
	"github.com/mynetz/tcg-storage-simulator/pkg/simulator"
	"github.com/mynetz/tcg-storage-simulator/pkg/ssc/pyrite"
)

// PyriteConfig extends pyrite.Options with simulator transport options.
type PyriteConfig struct {
	// MSID is the Manufacturing SID credential. A nil MSID causes
	// a random 32-byte value to be generated.
	MSID []byte

	// BaseComID is the first dynamically-allocated ComID. Defaults
	// to 0x1000.
	BaseComID uint16

	// NumComIDs is the number of consecutive ComIDs the simulator
	// serves. Defaults to 1.
	NumComIDs uint16

	// DataStoreSize is the Locking SP DataStore byte-table size in
	// bytes. Defaults to 4096.
	DataStoreSize int
}

// NewPyrite creates a Simulator preconfigured as a Pyrite SSC 2.01
// device with Admin SP and Locking SP fully populated. The returned
// Simulator satisfies io.ReadWriteCloser.
//
// The MSID used to initialise C_PIN_SID is available from
// Result().MSID after calling pyrite.Apply; callers that need it for
// authentication should store the Options.MSID they pass in.
func NewPyrite(cfg PyriteConfig) (*simulator.Simulator, error) {
	if cfg.BaseComID == 0 {
		cfg.BaseComID = 0x1000
	}
	if cfg.NumComIDs == 0 {
		cfg.NumComIDs = 1
	}

	result := pyrite.Apply(pyrite.Options{
		MSID:          cfg.MSID,
		BaseComID:     cfg.BaseComID,
		NumComIDs:     cfg.NumComIDs,
		DataStoreSize: cfg.DataStoreSize,
	})

	sim, err := simulator.New(simulator.Config{
		BaseComID:     cfg.BaseComID,
		NumComIDs:     cfg.NumComIDs,
		TPer:          result.TPer,
		ExtraFeatures: result.ExtraFeatures,
	})
	if err != nil {
		return nil, err
	}

	// Wire the Pyrite method registry into the session manager.
	sessMgr := sim.SessionManager()
	installPyriteRegistry(sessMgr, result)

	return sim, nil
}

// installPyriteRegistry merges the Pyrite-produced method handlers
// into the session manager's registry. The Session Manager methods
// (Properties, StartSession, etc.) are already registered by
// session.NewManager; the Pyrite methods (Activate, Revert,
// RevertSP, Get, Set, etc.) are added here.
func installPyriteRegistry(mgr *session.Manager, result pyrite.Result) {
	// The session manager's internal registry was created in
	// simulator.New → session.NewManager. We need to copy the Pyrite
	// handlers into it. Since both registries share the same
	// method.Registry type, we transfer entries via the exposed
	// ForEach method... but our Registry doesn't have that yet.
	//
	// Workaround for M8: the pyrite.Result.Registry contains Base +
	// Crypto + Pyrite methods. We re-register them into the
	// session manager's registry via its Merge method.
	mgr.MergeRegistry(result.Registry)
}
