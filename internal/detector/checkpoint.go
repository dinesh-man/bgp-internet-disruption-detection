package detector

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/klauspost/compress/zstd"
)

// checkpointVersion changes whenever the encoding below changes; older
// checkpoints are then ignored and the state is rebuilt from a snapshot.
const checkpointVersion = 1

var errCheckpointFormat = errors.New("checkpoint: unsupported or corrupt data")

// Checkpoint is one partition's saved state plus where to resume in Kafka.
type Checkpoint struct {
	partitions int // partition count of the topic when saved; prefix placement depends on it
	state      *partitionState
}

// encodeCheckpoint serialises the state in a compact binary form and compresses
// it with zstd (which also adds a checksum).
func encodeCheckpoint(c Checkpoint) ([]byte, error) {
	p := c.state
	b := make([]byte, 0, 64+len(p.prefixes)*(48+16*p.words))
	b = binary.AppendUvarint(b, checkpointVersion)
	b = binary.AppendUvarint(b, uint64(c.partitions)) //nolint:gosec // small positive
	b = binary.AppendVarint(b, int64(p.id))
	b = binary.AppendVarint(b, p.offset)
	b = binary.AppendVarint(b, p.watermark)
	b = binary.AppendVarint(b, p.snapshotTime.UnixNano())
	b = appendBool(b, p.warming)

	b = binary.AppendUvarint(b, uint64(len(p.peers.keys)))
	for i, k := range p.peers.keys {
		b = appendBytes(b, []byte(k.Collector))
		b = appendBytes(b, k.Addr.AsSlice())
		b = appendBool(b, p.peers.full[0].has(i))
		b = appendBool(b, p.peers.full[1].has(i))
	}
	b = appendWords(b, p.up)

	b = binary.AppendUvarint(b, uint64(len(p.prefixes)))
	for id, prefix := range p.prefixes {
		b = appendBytes(b, prefix.Addr().AsSlice())
		b = append(b, byte(prefix.Bits())) //nolint:gosec // 0..128
		b = binary.AppendUvarint(b, uint64(p.origin[id]))
		b = append(b, byte(p.status[id]))
		b = binary.AppendVarint(b, p.since[id])
		b = binary.AppendVarint(b, p.startedAt[id])
	}
	b = appendWords(b, p.bits)

	enc, err := zstd.NewWriter(nil, zstd.WithEncoderLevel(zstd.SpeedFastest))
	if err != nil {
		return nil, err
	}
	defer enc.Close()
	return enc.EncodeAll(b, nil), nil
}

func decodeCheckpoint(data []byte) (Checkpoint, error) {
	dec, err := zstd.NewReader(nil)
	if err != nil {
		return Checkpoint{}, err
	}
	defer dec.Close()
	raw, err := dec.DecodeAll(data, nil)
	if err != nil {
		return Checkpoint{}, fmt.Errorf("%w: %w", errCheckpointFormat, err)
	}
	r := reader{b: raw}
	if v := r.uvarint(); v != checkpointVersion {
		return Checkpoint{}, fmt.Errorf("%w: version %d", errCheckpointFormat, v)
	}
	partitions := int(r.uvarint()) //nolint:gosec // validated below
	id := int32(r.varint())        //nolint:gosec // written from an int32
	offset, watermark, snapshot := r.varint(), r.varint(), r.varint()
	warming := r.bool()

	nPeers := int(r.uvarint()) //nolint:gosec // bounded by data length checks in reader
	if nPeers > len(raw) {
		return Checkpoint{}, errCheckpointFormat
	}
	keys := make([]peerKey, nPeers)
	full4, full6 := make([]bool, nPeers), make([]bool, nPeers)
	for i := range keys {
		collector := string(r.bytes())
		addr, _ := netip.AddrFromSlice(r.bytes())
		keys[i] = peerKey{Collector: collector, Addr: addr}
		full4[i], full6[i] = r.bool(), r.bool()
	}
	p := newPartitionState(id, newPeerTable(keys, full4, full6), time.Unix(0, snapshot).UTC())
	p.offset, p.watermark, p.warming = offset, watermark, warming
	copy(p.up, r.words(p.words))

	nPrefixes := int(r.uvarint()) //nolint:gosec // bounded below
	if nPrefixes > len(raw) {
		return Checkpoint{}, errCheckpointFormat
	}
	p.prefixes = make([]netip.Prefix, nPrefixes)
	p.origin = make([]uint32, nPrefixes)
	p.status = make([]status, nPrefixes)
	p.since = make([]int64, nPrefixes)
	p.startedAt = make([]int64, nPrefixes)
	p.index = make(map[netip.Prefix]uint32, nPrefixes)
	for id := range nPrefixes {
		addr, _ := netip.AddrFromSlice(r.bytes())
		prefix := netip.PrefixFrom(addr, int(r.byte()))
		p.prefixes[id] = prefix
		p.index[prefix] = uint32(id)       //nolint:gosec // id < nPrefixes
		p.origin[id] = uint32(r.uvarint()) //nolint:gosec // written from a uint32
		p.status[id] = status(r.byte())
		p.since[id], p.startedAt[id] = r.varint(), r.varint()
		if p.status[id] != statusNormal {
			p.watch[uint32(id)] = struct{}{} //nolint:gosec // id < nPrefixes
		}
	}
	p.bits = r.words(nPrefixes * 2 * p.words)
	if r.err != nil || len(r.b) != 0 {
		return Checkpoint{}, errCheckpointFormat
	}
	return Checkpoint{partitions: partitions, state: p}, nil
}

func appendBool(b []byte, v bool) []byte {
	if v {
		return append(b, 1)
	}
	return append(b, 0)
}

func appendBytes(b, v []byte) []byte {
	return append(binary.AppendUvarint(b, uint64(len(v))), v...)
}

func appendWords(b []byte, w []uint64) []byte {
	b = binary.AppendUvarint(b, uint64(len(w)))
	for _, x := range w {
		b = binary.LittleEndian.AppendUint64(b, x)
	}
	return b
}

// reader decodes the checkpoint fields; after the first error it returns zero
// values and keeps err set.
type reader struct {
	b   []byte
	err error
}

func (r *reader) fail() { r.err, r.b = errCheckpointFormat, nil }

func (r *reader) uvarint() uint64 {
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.fail()
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) varint() int64 {
	v, n := binary.Varint(r.b)
	if n <= 0 {
		r.fail()
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) byte() byte {
	if len(r.b) < 1 {
		r.fail()
		return 0
	}
	v := r.b[0]
	r.b = r.b[1:]
	return v
}

func (r *reader) bool() bool { return r.byte() == 1 }

func (r *reader) bytes() []byte {
	n := r.uvarint()
	if n > uint64(len(r.b)) {
		r.fail()
		return nil
	}
	v := r.b[:n]
	r.b = r.b[n:]
	return v
}

func (r *reader) words(want int) []uint64 {
	n := r.uvarint()
	if r.err != nil || n != uint64(want) || n*8 > uint64(len(r.b)) { //nolint:gosec // want >= 0
		r.fail()
		return make([]uint64, max(want, 0))
	}
	w := make([]uint64, n)
	for i := range w {
		w[i] = binary.LittleEndian.Uint64(r.b[i*8:])
	}
	r.b = r.b[n*8:]
	return w
}

// CheckpointStore saves checkpoints in PostgreSQL, one row per partition.
type CheckpointStore struct {
	pool  *pgxpool.Pool
	topic string
}

// NewCheckpointStore returns a store for the given input topic.
func NewCheckpointStore(pool *pgxpool.Pool, topic string) *CheckpointStore {
	return &CheckpointStore{pool: pool, topic: topic}
}

// Save replaces the partition's checkpoint with data from encodeCheckpoint.
func (s *CheckpointStore) Save(ctx context.Context, partition int32, offset int64, snapshotTime time.Time, data []byte) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO detector.checkpoints (topic, partition, kafka_offset, snapshot_time, format_version, state)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (topic, partition) DO UPDATE SET
			kafka_offset = excluded.kafka_offset, snapshot_time = excluded.snapshot_time,
			format_version = excluded.format_version, state = excluded.state, saved_at = now()`,
		s.topic, partition, offset, snapshotTime, checkpointVersion, data)
	return err
}

// Load returns the partition's checkpoint, or ok=false when there is none or it
// was written in another format.
func (s *CheckpointStore) Load(ctx context.Context, partition int32) (Checkpoint, bool, error) {
	var (
		version int
		data    []byte
	)
	err := s.pool.QueryRow(ctx,
		`SELECT format_version, state FROM detector.checkpoints WHERE topic = $1 AND partition = $2`,
		s.topic, partition).Scan(&version, &data)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && version != checkpointVersion) {
		return Checkpoint{}, false, nil
	}
	if err != nil {
		return Checkpoint{}, false, err
	}
	c, err := decodeCheckpoint(data)
	if err != nil {
		return Checkpoint{}, false, err
	}
	return c, true, nil
}
