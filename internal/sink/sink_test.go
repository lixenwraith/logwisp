package sink

import (
	"bytes"
	"testing"

	"github.com/lixenwraith/logwisp/internal/core"
)

// Batches hold whole payloads, each once and in order, within the bound
// unless a batch is one payload, and a batch ends short of the bound only
// when the next payload would cross it or none is left.
func FuzzBatchesHoldWholePayloadsInOrderWithinTheBound(f *testing.F) {
	f.Add([]byte{1, 200, 17, 255, 3, 0, 64}, uint8(16))
	f.Add([]byte{128, 128, 128}, uint8(16)) // two fill a batch exactly
	f.Add([]byte{255, 1, 255}, uint8(64))   // payloads past the bound alone
	f.Add([]byte{0, 0, 1}, uint8(1))
	f.Fuzz(func(t *testing.T, sizes []byte, unit uint8) {
		var payloads, written [][]byte // written leaves out the empty ones
		for i, size := range sizes {
			payloads = append(payloads, bytes.Repeat([]byte{byte(i + 1)}, int(size)*int(unit)))
			if len(payloads[i]) > 0 {
				written = append(written, payloads[i])
			}
		}
		const bound = core.SinkWriteBatchBytes
		at := 0
		_, ok := Batches(nil, payloads, Bytes, func(batch []byte, n int) bool {
			if n < 1 || at+n > len(written) {
				t.Fatalf("batch at payload %d counts %d of %d payloads", at, n, len(written))
			}
			if want := bytes.Join(written[at:at+n], nil); !bytes.Equal(batch, want) {
				t.Fatalf("batch at payload %d is not payloads %d to %d", at, at, at+n)
			}
			if n > 1 && len(batch) > bound {
				t.Fatalf("batch of %d payloads is %d bytes", n, len(batch))
			}
			if at += n; at < len(written) && len(batch)+len(written[at]) <= bound {
				t.Fatalf("payload %d fits the %d-byte batch it was left out of", at, len(batch))
			}
			return true
		})
		if !ok || at != len(written) {
			t.Fatalf("batches carried %d of %d payloads, ok %t", at, len(written), ok)
		}
	})
}

// A write that fails ends the batches there: a sink that gave up on its
// output writes none of what is left
func TestBatchesEndAtAFailedWrite(t *testing.T) {
	payloads := [][]byte{make([]byte, core.SinkWriteBatchBytes), {1}, {2}}
	writes := 0
	if _, ok := Batches(nil, payloads, Bytes, func([]byte, int) bool { writes++; return false }); ok || writes != 1 {
		t.Fatalf("%d writes, ok %t; want the one that failed", writes, ok)
	}
}
