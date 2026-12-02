// Package server serves the simulator's TPer core over the TPer socket
// protocol, whose messages go-tcg-storage defines in package tpersock.
//
// The server is the back end of the protocol. Front ends, such as
// go-tcg-storage's socket drive and later QEMU's emulated NVMe controller,
// connect to it and forward the Security Send and Security Receive
// commands of their host as IF_SEND and IF_RECV requests. The server hands
// them to the core and answers with the core's response; it knows nothing
// about TCG Storage itself.
//
// The core keeps the state of the drive, so the state outlives every
// connection. The server keeps only what the protocol needs: the
// generation of its events and, per connection, the negotiated maximum
// transfer. It serves one front end at a time and handles its requests
// strictly in order, as the protocol requires.
//
// The design behind this package is described in docs/design.md, section
// "Socket protocol".
package server
