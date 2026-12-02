// Package simulator provides a simulated TCG Storage drive that runs in
// the process of its host. It implements go-tcg-storage's drive.DriveIntf,
// so tests open it instead of a device, the way go-tpm's tests open a TPM
// simulator:
//
//	sim, err := simulator.New()
//	if err != nil {
//		return err
//	}
//	c, err := core.NewCoreFromDrive(sim)
//
// The drive plays the storage controller in front of the simulator's TPer
// core. It answers what the controller owns and forwards the TCG security
// protocols to the core; docs/design.md describes this split in the
// section "Front ends".
package simulator
