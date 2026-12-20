package protocol

// newInsecureLegacyPacketMuxForTest explicitly opts an existing test Mux into
// the legacy packet transport path. The production default rejects UDP until
// the negotiated packet-nonce protocol is adopted; tests that exercise the
// packet carrier must acknowledge that opt-in just like a compatibility user.
func newInsecureLegacyPacketMuxForTest(isClient bool) *Mux {
	return NewMux(isClient).SetAllowInsecureLegacyPacketNonce(true)
}
