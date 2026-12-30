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
	parts, err := l.PartitionLag(ctx, group, topic)
	if err != nil {
		return 0, err
	}
	var lag int64
	for _, n := range parts {
		lag += n
	}
	return lag, nil
}

// PartitionLag returns, per partition of topic, the records group has not
// committed yet.
func (l *LagReader) PartitionLag(ctx context.Context, group, topic string) (map[int32]int64, error) {
	n, err := partitions(ctx, l.client, topic)
	if err != nil {
		return nil, err
	}
	parts := make([]int32, n)
	for i := range parts {
		parts[i] = int32(i) //nolint:gosec // partition counts are small
	}
	c := &Consumer{client: l.client}
	end, err := c.ListOffsets(ctx, topic, parts, OffsetLatest)
	if err != nil {
		return nil, err
	}
	start, err := c.ListOffsets(ctx, topic, parts, OffsetEarliest)
	if err != nil {
		return nil, err
	}

	req := kmsg.NewPtrOffsetFetchRequest()
	req.Group = group
	rt := kmsg.NewOffsetFetchRequestTopic()
	rt.Topic, rt.Partitions = topic, parts
	req.Topics = append(req.Topics, rt)
	resp, err := req.RequestWith(ctx, l.client)
	if err != nil {
		return nil, fmt.Errorf("offset fetch: %w", err)
	}
	if err := kerr.ErrorForCode(resp.ErrorCode); err != nil {
		return nil, fmt.Errorf("offset fetch %s: %w", group, err)
	}
	committed := map[int32]int64{}
	for _, t := range resp.Topics {
		for _, p := range t.Partitions {
			if p.Offset >= 0 {
				committed[p.Partition] = p.Offset
			}
		}
	}
	lag := make(map[int32]int64, len(parts))
	for _, p := range parts {
		from, ok := committed[p]
		if !ok {
			from = start[p]
		}
		lag[p] = max(end[p]-from, 0)
	}
	return lag, nil
}

// PositionLag returns, per partition, the records of topic after positions (the
// next offset a consumer will read), for consumers that keep their positions
// themselves instead of committing them to Kafka.
func (l *LagReader) PositionLag(ctx context.Context, topic string, positions map[int32]int64) (map[int32]int64, error) {
	if len(positions) == 0 {
		return map[int32]int64{}, nil
	}
	parts := make([]int32, 0, len(positions))
	for p := range positions {
		parts = append(parts, p)
	}
	end, err := (&Consumer{client: l.client}).ListOffsets(ctx, topic, parts, OffsetLatest)
	if err != nil {
		return nil, err
	}
	lag := make(map[int32]int64, len(parts))
	for p, pos := range positions {
		lag[p] = max(end[p]-pos, 0)
	}
	return lag, nil
}
