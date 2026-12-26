package kafka

import (
	"context"
	"errors"
	"fmt"

	"github.com/twmb/franz-go/pkg/kerr"
	"github.com/twmb/franz-go/pkg/kgo"
	"github.com/twmb/franz-go/pkg/kmsg"
)

// LagReader reports how far a consumer group is behind on a topic.
type LagReader struct {
	client *kgo.Client
}

// NewLagReader creates a reader with its own client.
func NewLagReader(brokers []string) (*LagReader, error) {
	if len(brokers) == 0 {
		return nil, errors.New("kafka lag reader: no brokers")
	}
	client, err := kgo.NewClient(kgo.SeedBrokers(brokers...), kgo.ClientID("lag-reader"))
	if err != nil {
		return nil, fmt.Errorf("kafka lag reader: %w", err)
	}
	return &LagReader{client: client}, nil
}

// Close releases the client.
func (l *LagReader) Close() { l.client.Close() }

// Lag returns the number of records on topic that group has not committed yet.
// Partitions the group has never committed count from their start.
func (l *LagReader) Lag(ctx context.Context, group, topic string) (int64, error) {
	n, err := partitions(ctx, l.client, topic)
	if err != nil {
		return 0, err
	}
	parts := make([]int32, n)
	for i := range parts {
		parts[i] = int32(i) //nolint:gosec // partition counts are small
	}
	c := &Consumer{client: l.client}
	end, err := c.ListOffsets(ctx, topic, parts, OffsetLatest)
	if err != nil {
		return 0, err
	}
	start, err := c.ListOffsets(ctx, topic, parts, OffsetEarliest)
	if err != nil {
		return 0, err
	}

	req := kmsg.NewPtrOffsetFetchRequest()
	req.Group = group
	rt := kmsg.NewOffsetFetchRequestTopic()
	rt.Topic, rt.Partitions = topic, parts
	req.Topics = append(req.Topics, rt)
	resp, err := req.RequestWith(ctx, l.client)
	if err != nil {
		return 0, fmt.Errorf("offset fetch: %w", err)
	}
	if err := kerr.ErrorForCode(resp.ErrorCode); err != nil {
		return 0, fmt.Errorf("offset fetch %s: %w", group, err)
	}
	committed := map[int32]int64{}
	for _, t := range resp.Topics {
		for _, p := range t.Partitions {
			if p.Offset >= 0 {
				committed[p.Partition] = p.Offset
			}
		}
	}
	var lag int64
	for _, p := range parts {
		from, ok := committed[p]
		if !ok {
			from = start[p]
		}
		lag += max(end[p]-from, 0)
	}
	return lag, nil
}
