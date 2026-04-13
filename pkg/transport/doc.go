// Package transport demultiplexes raw IF-SEND / IF-RECV payloads by
// ProtocolID and routes them to the communications layer (ProtocolID
// 0x01), the ComID management handler (ProtocolID 0x02), or the
// security-protocol list responder (ProtocolID 0x00).
//
// Reference: TCG Storage Architecture Core Specification v2.01 §3.3.1
// "Communicating With the TPer Through the Interface Protocol" and
// §3.3.4 "Protocol Layers".
package transport
