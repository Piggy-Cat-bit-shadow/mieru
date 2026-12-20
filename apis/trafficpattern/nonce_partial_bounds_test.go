package trafficpattern

import (
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
)

// A caller may set only the NoncePattern upper bound, just as the TCP fragment
// configuration supports MaxLen without MinLen. Generating an implicit MinLen
// above the explicit upper bound must not produce an invalid effective pattern.
func TestPartialNonceMaxLenKeepsEffectiveBoundsValid(t *testing.T) {
	for maxLen := int32(0); maxLen <= maxNoncePatternLen; maxLen++ {
		for _, unlockAll := range []bool{false, true} {
			for seed := int32(0); seed < 16; seed++ {
				origin := &appctlpb.TrafficPattern{
					Seed:      proto.Int32(seed),
					UnlockAll: proto.Bool(unlockAll),
					Nonce: &appctlpb.NoncePattern{
						MaxLen: proto.Int32(maxLen),
					},
				}
				cfg, err := NewConfig(origin)
				if err != nil {
					t.Fatalf("NewConfig(maxLen=%d unlockAll=%v seed=%d) failed: %v", maxLen, unlockAll, seed, err)
				}
				effective := cfg.Effective().GetNonce()
				if effective.GetMaxLen() != maxLen {
					t.Errorf("maxLen=%d unlockAll=%v seed=%d: explicit max was changed to %d", maxLen, unlockAll, seed, effective.GetMaxLen())
				}
				if effective.GetMinLen() > effective.GetMaxLen() {
					t.Errorf("maxLen=%d unlockAll=%v seed=%d: generated minLen %d exceeds explicit maxLen %d", maxLen, unlockAll, seed, effective.GetMinLen(), effective.GetMaxLen())
				}
				if err := Validate(cfg.Effective()); err != nil {
					t.Errorf("maxLen=%d unlockAll=%v seed=%d: Validate(Effective()) failed: %v", maxLen, unlockAll, seed, err)
				}
			}
		}
	}
}
