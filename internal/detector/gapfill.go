package detector

import (
	"context"
	"fmt"
	"slices"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/kafka"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/mrt"
	"github.com/dinesh-man/bgp-internet-disruption-detection/internal/platform/ris"
	routingv1 "github.com/dinesh-man/bgp-internet-disruption-detection/proto/routing/v1"
)

// RecordTimer reports when the records at given offsets were observed; the
// normalizer stamps each record with the BGP observation time.
type RecordTimer interface {
	RecordTimes(ctx context.Context, topic string, offsets map[int32]int64) (map[int32]time.Time, error)
}

// archiveSource offset marks anomalies that came from archive files while
// filling the gap before Kafka's oldest record.
const archiveSource = -1

// publicationWait is how long to wait for RIPE to publish a recent update file.
const publicationWait = 30 * time.Minute

// SetArchive enables filling the gap between a snapshot and Kafka's oldest
// record from the RIS archive's 5-minute update files.
func (s *Service) SetArchive(a *ris.UpdateFiles) { s.archive = a }

// fillGap brings states built from a snapshot up to Kafka's oldest record, for
// partitions where Kafka no longer holds every change since the snapshot (a first
// start, or checkpoints lost): it applies the archive's update files from the
// snapshot time up to the time of each partition's oldest Kafka record, then
// resumes Kafka there. Kafka keeps deleting old records while this runs, so it
// repeats until no gap is left. It returns, per partition, the offset to resume
// at; partitions without a gap are left out.
func (s *Service) fillGap(ctx context.Context, states map[int32]*partitionState, snapshot time.Time) (map[int32]int64, error) {
	timer, ok := s.control.(RecordTimer)
	if !ok || s.archive == nil {
		return nil, nil
	}
	parts := make([]int32, 0, len(states))
	cursor := map[int32]time.Time{} // archive applied up to (excluding) this time
	for p := range states {
		parts = append(parts, p)
		cursor[p] = snapshot
	}
	slices.Sort(parts)
	resume := map[int32]int64{}
	r := s.rules()
	began := time.Now()
	var records int64
	for round := 1; ; round++ {
		starts, err := s.control.ListOffsets(ctx, s.cfg.InputTopic, parts, kafka.OffsetEarliest)
		if err != nil {
			return nil, err
		}
		ends, err := s.control.ListOffsets(ctx, s.cfg.InputTopic, parts, kafka.OffsetLatest)
		if err != nil {
			return nil, err
		}
		oldest := map[int32]int64{}
		for _, p := range parts {
			if starts[p] > 0 && starts[p] < ends[p] { // records have been deleted since the topic began
				oldest[p] = starts[p]
			}
		}
		times, err := timer.RecordTimes(ctx, s.cfg.InputTopic, oldest)
		if err != nil {
			return nil, err
		}
		var need []int32
		until := time.Time{}
		for _, p := range parts {
			if t, ok := times[p]; ok && t.After(cursor[p]) {
				need = append(need, p)
				until = maxTime(until, t)
			}
		}
		if len(need) == 0 {
			for p := range resume {
				resume[p] = starts[p] // Kafka's oldest record now, no later than the archive's end
			}
			if records > 0 || round > 1 {
				s.log.Info("gap before Kafka filled from the RIS archive", "partitions", len(resume), "records", records,
					"rounds", round-1, "duration", time.Since(began).Round(time.Second).String())
			}
			return resume, nil
		}
		from := until
		for _, p := range need {
			from = minTime(from, cursor[p])
		}
		s.log.Info("filling the gap before Kafka's oldest record from the RIS archive", "round", round, "from", from,
			"until", until, "partitions", need)
		n, err := s.applyArchive(ctx, states, need, cursor, times, from, until, r)
		records += n
		if err != nil {
			return nil, err
		}
		for _, p := range need {
			cursor[p], resume[p] = times[p], starts[p]
		}
	}
}

// applyArchive applies the archive records of [from, until) to the needy
// partitions, each only up to the time of its oldest Kafka record.
func (s *Service) applyArchive(ctx context.Context, states map[int32]*partitionState, need []int32,
	cursor, limit map[int32]time.Time, from, until time.Time, r rules) (int64, error) {
	var n int64
	for t := from.Truncate(ris.Slot); t.Before(until); t = t.Add(ris.Slot) {
		files, err := s.waitForSlot(ctx, t)
		if err != nil {
			return n, err
		}
		before := n
		err = ris.MergeFiles(ctx, files, func(collector, _ string, _ int, u mrt.Update) error {
			for _, ev := range archiveEvents(collector, u) {
				key := ev.GetRoute().GetPrefix()
				for _, p := range need {
					if u.Time.Before(cursor[p]) || !u.Time.Before(limit[p]) {
						continue
					}
					if ev.GetPeerState() != nil || kafka.PartitionForKey([]byte(key), s.partitions) == p {
						s.applyEvent(ctx, states[p], ev, kafka.Message{Partition: p, Offset: archiveSource}, r)
						n++
					}
				}
			}
			return nil
		})
		ris.Remove(files) // applied: no need to keep gigabytes of files
		if err != nil {
			return n, err
		}
		s.metrics.GapFillRecords.Add(float64(n - before))
	}
	return n, nil
}

// waitForSlot downloads a slot's files, waiting while RIPE has not published
// any of them yet (files appear a few minutes after their slot ends).
func (s *Service) waitForSlot(ctx context.Context, t time.Time) (map[string]string, error) {
	deadline := time.Now().Add(publicationWait)
	for {
		files, err := s.archive.Slot(ctx, t)
		if err != nil || len(files) > 0 {
			return files, err
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("RIS archive: no update files for %s after waiting %s", t.Format(time.RFC3339), publicationWait)
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Minute):
		}
	}
}

// archiveEvents converts one archive record into routing events the way the
// normalizer converts the same message from RIS Live: announcements, then
// withdrawals, or a session coming up or going down.
func archiveEvents(collector string, u mrt.Update) []*routingv1.RoutingEvent {
	base := func() *routingv1.RoutingEvent {
		return &routingv1.RoutingEvent{
			Source: "risarchive", Collector: collector + ".ripe.net", Peer: u.PeerAddr.String(), PeerAsn: u.PeerASN,
			EventTime: timestamppb.New(u.Time),
		}
	}
	if u.StateChange {
		var state routingv1.PeerState
		switch {
		case u.Established():
			state = routingv1.PeerState_PEER_STATE_UP
		case u.OldState == 6:
			state = routingv1.PeerState_PEER_STATE_DOWN
		default:
			return nil
		}
		e := base()
		e.Payload = &routingv1.RoutingEvent_PeerState{PeerState: &routingv1.PeerStateChange{State: state}}
		return []*routingv1.RoutingEvent{e}
	}
	var out []*routingv1.RoutingEvent
	for _, a := range u.Announced {
		for _, p := range a.Prefixes {
			e := base()
			e.Payload = &routingv1.RoutingEvent_Route{Route: &routingv1.RouteChange{
				Action: routingv1.Action_ACTION_ANNOUNCE, Prefix: p.String(), OriginAsn: u.Origin, AsPath: u.Path,
			}}
			out = append(out, e)
		}
	}
	for _, p := range u.Withdrawn {
		e := base()
		e.Payload = &routingv1.RoutingEvent_Route{Route: &routingv1.RouteChange{Action: routingv1.Action_ACTION_WITHDRAW, Prefix: p.String()}}
		out = append(out, e)
	}
	return out
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}
