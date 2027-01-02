package s5client

// dialOutbound is replaceable in tests that need to observe upstream dials.
var dialOutbound = clientParams{}.tunnelDialer(false).DialContext
