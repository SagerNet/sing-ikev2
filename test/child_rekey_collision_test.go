package test

import (
	"net/netip"
	"testing"
)

func TestSimultaneousChildRekey(t *testing.T) {
	t.Parallel()
	requireStrongSwanInterop(t)
	exerciseRekeyCollision(t, rekeyCollisionScenarioOptions{
		nameSuffix:      "child-collision",
		clientAddress:   netip.MustParseAddr("10.108.0.2"),
		serverAddress:   netip.MustParseAddr("10.108.0.1"),
		trafficIdentity: 0xa800,
	})
}
