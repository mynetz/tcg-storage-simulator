// Package stream implements the TCG token stream codec: atoms (tiny,
// short, medium, long, empty), control tokens, and method-call
// serialisation. It operates purely on byte slices and is the layer
// immediately inside a Data SubPacket payload.
//
// Reference: TCG Storage Architecture Core Specification v2.01 §3.2.2
// "Data Stream Encoding" (Tables 04–14) and §3.2.4 "Methods".
package stream
