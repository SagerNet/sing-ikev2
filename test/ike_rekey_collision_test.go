package test

import (
	"net/netip"
	"testing"
)

func TestSimultaneousIKERekey(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	exerciseRekeyCollision(t, rekeyCollisionScenarioOptions{
		nameSuffix:      "ike-collision",
		clientAddress:   netip.MustParseAddr("10.110.0.2"),
		serverAddress:   netip.MustParseAddr("10.110.0.1"),
		ikeCollision:    true,
		trafficIdentity: 0xaa00,
	})
}
