package trafficpattern

import (
	"math/rand"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/enfein/mieru/v3/pkg/appctl/appctlpb"
)

// Generated effective fields must always be a valid TrafficPattern, even when
// callers set only part of a nested message. This is a deterministic property
// sample over valid partial inputs; it is not a randomized fuzz target.
func TestGeneratedEffectiveIsAlwaysValid(t *testing.T) {
	rng := rand.New(rand.NewSource(20261221))
	for iteration := 0; iteration < 5000; iteration++ {
		origin := &appctlpb.TrafficPattern{
			Seed:      proto.Int32(rng.Int31()),
			UnlockAll: proto.Bool(rng.Intn(2) == 1),
		}
		if rng.Intn(2) == 0 {
			fragment := &appctlpb.TCPFragment{}
			if rng.Intn(2) == 0 {
				fragment.Enable = proto.Bool(rng.Intn(2) == 1)
			}
			if rng.Intn(2) == 0 {
				fragment.MaxSleepMs = proto.Int32(int32(rng.Intn(maxTCPFragmentSleepMs + 1)))
			}
			if rng.Intn(2) == 0 {
				fragment.Target = appctlpb.TCPFragmentTarget(rng.Intn(2)).Enum()
			}
			switch rng.Intn(4) {
			case 1:
				fragment.MinLen = proto.Int32(int32(rng.Intn(maxTCPFragmentLen + 1)))
			case 2:
				fragment.MaxLen = proto.Int32(int32(rng.Intn(maxTCPFragmentLen + 1)))
			case 3:
				minLen := rng.Intn(maxTCPFragmentLen + 1)
				maxLen := minLen + rng.Intn(maxTCPFragmentLen-minLen+1)
				fragment.MinLen = proto.Int32(int32(minLen))
				fragment.MaxLen = proto.Int32(int32(maxLen))
			}
			if rng.Intn(2) == 0 {
				choices := []int32{0}
				choices = append(choices, 2, 3, 4, 16)
				fragment.MaxFragments = proto.Int32(choices[rng.Intn(len(choices))])
			}
			origin.TcpFragment = fragment
		}
		if rng.Intn(2) == 0 {
			nonce := &appctlpb.NoncePattern{}
			if rng.Intn(2) == 0 {
				nonce.Type = appctlpb.NonceType(rng.Intn(4)).Enum()
			}
			if rng.Intn(2) == 0 {
				nonce.ApplyToAllUDPPacket = proto.Bool(rng.Intn(2) == 1)
			}
			switch rng.Intn(4) {
			case 1:
				nonce.MinLen = proto.Int32(int32(rng.Intn(maxNoncePatternLen + 1)))
			case 2:
				nonce.MaxLen = proto.Int32(int32(rng.Intn(maxNoncePatternLen + 1)))
			case 3:
				minLen := rng.Intn(maxNoncePatternLen + 1)
				maxLen := minLen + rng.Intn(maxNoncePatternLen-minLen+1)
				nonce.MinLen = proto.Int32(int32(minLen))
				nonce.MaxLen = proto.Int32(int32(maxLen))
			}
			if rng.Intn(2) == 0 {
				nonce.CustomHexStrings = []string{"aabbcc", "0102"}
			}
			origin.Nonce = nonce
		}
		if rng.Intn(2) == 0 {
			padding := &appctlpb.PaddingPattern{}
			if rng.Intn(2) == 0 {
				padding.MaxMiddlePaddingLen = proto.Int32(int32(rng.Intn(maxPaddingLen + 1)))
			}
			if rng.Intn(2) == 0 {
				padding.MaxEndPaddingLen = proto.Int32(int32(rng.Intn(maxPaddingLen + 1)))
			}
			origin.Padding = padding
		}
		if rng.Intn(2) == 0 {
			lowEntropy := &appctlpb.LowEntropyPattern{}
			if rng.Intn(2) == 0 {
				mode := appctlpb.LowEntropyMode(rng.Intn(5))
				lowEntropy.Mode = mode.Enum()
			}
			if rng.Intn(2) == 0 {
				rotations := []appctlpb.LowEntropyMaskRotation{0, 1, 2, 15, 16, 32, 240}
				lowEntropy.MaskRotation = rotations[rng.Intn(len(rotations))].Enum()
			}
			origin.LowEntropy = lowEntropy
		}
		if err := Validate(origin); err != nil {
			t.Fatalf("generated invalid input at iteration %d: %v", iteration, err)
		}
		cfg, err := NewConfig(origin)
		if err != nil {
			t.Fatalf("NewConfig() rejected a Validate-valid input at iteration %d: %v", iteration, err)
		}
		if err := Validate(cfg.Effective()); err != nil {
			t.Fatalf("effective pattern is invalid at iteration %d: %v; input=%v effective=%v", iteration, err, origin, cfg.Effective())
		}
	}
}
