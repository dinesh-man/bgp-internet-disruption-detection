package kafka

import (
	"fmt"
	"testing"

	"github.com/twmb/franz-go/pkg/kgo"
)

func TestPartitionForKeyMatchesProducer(t *testing.T) {
	// Producers use franz-go's default partitioner; consumers that locate keys
	// themselves (detector: snapshot prefixes, correlator: networks) must agree.
	tp := kgo.StickyKeyPartitioner(nil).ForTopic("t")
	for i := range 5000 {
		key := []byte(fmt.Sprintf("%d.%d.%d.0/24", i%223+1, i/223%256, i%256))
		switch i % 3 {
		case 0:
			key = []byte(fmt.Sprintf("2001:db8:%x::/48", i))
		case 1:
			key = []byte(fmt.Sprint(i * 7919))
		}
		for _, n := range []int{1, 3, 6, 12} {
			want := tp.Partition(&kgo.Record{Key: key}, n)
			if got := int(PartitionForKey(key, n)); got != want {
				t.Fatalf("PartitionForKey(%q, %d) = %d, kafka chose %d", key, n, got, want)
			}
		}
	}
}
