// Package tper implements the Trusted Peripheral (TPer) core of the
// simulator: the TCG Storage behaviour behind security protocols 0x01 and
// 0x02.
//
// The core is the back end of the simulator. Front ends, such as the
// in-process drive in pkg/simulator, play the storage controller: they
// receive IF-SEND and IF-RECV commands, answer what the controller owns
// (security protocol 0x00), and forward everything else to the core. The
// core does not know which front end calls it.
//
// The core is portable and deterministic. It uses only the Go standard
// library and go-tcg-storage's wire packages, and it starts no goroutines.
// It reports commands it rejects at the interface level as typed errors,
// which each front end maps to the status its interface defines.
//
// The design behind this package is described in docs/design.md.
package tper
