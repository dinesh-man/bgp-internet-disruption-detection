package correlator

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"go.mongodb.org/mongo-driver/v2/bson"
	"go.mongodb.org/mongo-driver/v2/mongo"
	"go.mongodb.org/mongo-driver/v2/mongo/options"
	"go.mongodb.org/mongo-driver/v2/x/mongo/driver/connstring"
)

// Evidence is an incident's evidence document in MongoDB: everything the report
// is based on, in one document that grows as the incident evolves and is read
// whole. Its content hash is also stored with the incident in PostgreSQL.
type Evidence struct {
	ID               string           `bson:"_id"`
	Kind             string           `bson:"kind"`
	Status           string           `bson:"status"`
	Network          *NetworkInfo     `bson:"network,omitempty"`
	NewOrigin        *NetworkInfo     `bson:"new_origin,omitempty"`
	Country          string           `bson:"country,omitempty"`
	StartedAt        time.Time        `bson:"started_at"`
	EndedAt          *time.Time       `bson:"ended_at,omitempty"`
	Rules            RuleEvidence     `bson:"rules"`
	NetworkPrefixes  int              `bson:"network_prefixes"`
	AffectedPrefixes int              `bson:"affected_prefixes"`
	CurrentPrefixes  int              `bson:"current_prefixes"`
	PeakPrefixes     int              `bson:"peak_prefixes"`
	Prefixes         []PrefixEvidence `bson:"prefixes,omitempty"`
	Members          []MemberEvidence `bson:"members,omitempty"`
	Summary          string           `bson:"summary"`
	ContentHash      string           `bson:"content_hash"`
	UpdatedAt        time.Time        `bson:"updated_at"`
	ExpiresAt        *time.Time       `bson:"expires_at,omitempty"` // TTL index: removed after this time
}

// NetworkInfo identifies a network with its registered details.
type NetworkInfo struct {
	ASN     uint32 `bson:"asn" json:"asn"`
	Name    string `bson:"name,omitempty" json:"-"`
	Org     string `bson:"org,omitempty" json:"-"`
	Country string `bson:"country,omitempty" json:"-"`
}

// RuleEvidence records the rules an incident was decided with.
type RuleEvidence struct {
	Share         float64 `bson:"share" json:"share"`
	MinPrefixes   int     `bson:"min_prefixes" json:"min_prefixes"`
	LargePrefixes int     `bson:"large_prefixes" json:"large_prefixes"`
	LargeShare    float64 `bson:"large_share" json:"large_share"`
	QuietMinutes  float64 `bson:"quiet_minutes" json:"quiet_minutes"`
	Country       string  `bson:"country,omitempty" json:"country,omitempty"`
}

// PrefixEvidence is one prefix-level anomaly of an incident.
type PrefixEvidence struct {
	AnomalyID     string     `bson:"anomaly_id" json:"anomaly_id"`
	Prefix        string     `bson:"prefix" json:"prefix"`
	Kind          string     `bson:"kind" json:"kind"`
	NewOrigin     uint32     `bson:"new_origin,omitempty" json:"new_origin,omitempty"`
	StartedAt     time.Time  `bson:"started_at" json:"started_at"`
	EndedAt       *time.Time `bson:"ended_at,omitempty" json:"ended_at,omitempty"`
	Resolution    string     `bson:"resolution,omitempty" json:"resolution,omitempty"`
	BaselinePeers int        `bson:"baseline_peers" json:"baseline_peers"`
	VisiblePeers  int        `bson:"visible_peers" json:"visible_peers"`
	RPKI          string     `bson:"rpki,omitempty" json:"rpki,omitempty"`
	WarmingUp     bool       `bson:"warming_up,omitempty" json:"warming_up,omitempty"`
}

// MemberEvidence is a network incident that is part of a country incident.
type MemberEvidence struct {
	IncidentID      string    `bson:"incident_id" json:"incident_id"`
	ASN             uint32    `bson:"asn" json:"asn"`
	Name            string    `bson:"name,omitempty" json:"-"`
	StartedAt       time.Time `bson:"started_at" json:"started_at"`
	PeakPrefixes    int       `bson:"peak_prefixes" json:"peak_prefixes"`
	NetworkPrefixes int       `bson:"network_prefixes" json:"network_prefixes"`
}

// TimelineEntry is one event in an incident's history. Entries are deterministic,
// so adding them again (after a retry) does not duplicate them.
type TimelineEntry struct {
	At        time.Time `bson:"at"`
	Event     string    `bson:"event"`
	Prefix    string    `bson:"prefix,omitempty"`
	AnomalyID string    `bson:"anomaly_id,omitempty"`
	MemberID  string    `bson:"member_incident_id,omitempty"`
}

// EvidenceWrite is one evidence document and the timeline entries to add.
type EvidenceWrite struct {
	Doc      Evidence
	Timeline []TimelineEntry
}

// contentHash is the SHA-256 of the evidence in a fixed, canonical form: the
// facts and measurements only — not names (reference data can change), report
// text or bookkeeping times — so replaying the same data yields the same hash.
func contentHash(e Evidence) string {
	canon := struct {
		Kind      string           `json:"kind"`
		Network   *NetworkInfo     `json:"network,omitempty"`
		NewOrigin *NetworkInfo     `json:"new_origin,omitempty"`
		Country   string           `json:"country,omitempty"`
		StartedAt time.Time        `json:"started_at"`
		EndedAt   *time.Time       `json:"ended_at,omitempty"`
		Rules     RuleEvidence     `json:"rules"`
		Size      int              `json:"network_prefixes"`
		Prefixes  []PrefixEvidence `json:"prefixes,omitempty"`
		Members   []MemberEvidence `json:"members,omitempty"`
	}{e.Kind, e.Network, e.NewOrigin, "", e.StartedAt.UTC(), e.EndedAt, e.Rules, e.NetworkPrefixes, e.Prefixes, e.Members}
	if e.Kind == kindCountry {
		canon.Country = e.Country // the country is the subject, not reference data about a network
	}
	b, err := json.Marshal(canon)
	if err != nil {
		panic(fmt.Sprintf("evidence is always serialisable: %v", err))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func networkInfo(asn uint32, l Lookups) *NetworkInfo {
	n := l.Get(asn)
	return &NetworkInfo{ASN: asn, Name: n.Name, Org: n.Org, Country: n.Country}
}

func ruleEvidence(r Rules) RuleEvidence {
	return RuleEvidence{Share: r.Share, MinPrefixes: r.MinPrefixes, LargePrefixes: r.LargePrefixes,
		LargeShare: r.LargeShare, QuietMinutes: r.QuietPeriod.Minutes()}
}

// networkEvidence builds a network incident's evidence document and timeline.
func networkEvidence(inc *incident, l Lookups, r Rules, retention time.Duration) EvidenceWrite {
	doc := Evidence{
		ID: inc.id, Kind: inc.kind, Status: status(inc.open), Network: networkInfo(inc.asn, l),
		Country: l.Get(inc.asn).Country, StartedAt: inc.startedAt.UTC(), Rules: ruleEvidence(r),
		NetworkPrefixes: inc.networkPrefixes, AffectedPrefixes: len(inc.anomalies), CurrentPrefixes: inc.current,
		PeakPrefixes: inc.peak, Summary: inc.summary, UpdatedAt: time.Now().UTC(),
	}
	if inc.kind == kindHijack {
		doc.NewOrigin = networkInfo(inc.newOrigin, l)
	}
	timeline := []TimelineEntry{{At: doc.StartedAt, Event: "opened"}}
	for _, a := range inc.anomalies {
		p := PrefixEvidence{
			AnomalyID: a.id, Prefix: a.prefix.String(), Kind: a.kind, NewOrigin: a.newOrigin, StartedAt: a.startedAt.UTC(),
			BaselinePeers: a.baseline, VisiblePeers: a.visible, RPKI: a.rpki, WarmingUp: a.warming, Resolution: a.resolution,
		}
		timeline = append(timeline, TimelineEntry{At: p.StartedAt, Event: "prefix_affected", Prefix: p.Prefix, AnomalyID: a.id})
		if !a.open() {
			end := a.endedAt.UTC()
			p.EndedAt = &end
			timeline = append(timeline, TimelineEntry{At: end, Event: "prefix_" + a.resolution, Prefix: p.Prefix, AnomalyID: a.id})
		}
		doc.Prefixes = append(doc.Prefixes, p)
	}
	slices.SortFunc(doc.Prefixes, func(x, y PrefixEvidence) int { return strings.Compare(x.AnomalyID, y.AnomalyID) })
	closeEvidence(&doc, inc.open, inc.endedAt, retention, &timeline)
	doc.ContentHash = contentHash(doc)
	return EvidenceWrite{Doc: doc, Timeline: timeline}
}

func closeEvidence(doc *Evidence, open bool, ended time.Time, retention time.Duration, timeline *[]TimelineEntry) {
	if open {
		return
	}
	end := ended.UTC()
	expires := end.Add(retention)
	doc.EndedAt, doc.ExpiresAt = &end, &expires
	*timeline = append(*timeline, TimelineEntry{At: end, Event: "closed"})
}

func status(open bool) string {
	if open {
		return "open"
	}
	return "closed"
}

// EvidenceStore writes evidence documents to the MongoDB "incidents" collection
// of the evidence database.
type EvidenceStore struct {
	client *mongo.Client
	coll   *mongo.Collection
}

// ConnectEvidence connects to MongoDB; the URI names the database.
func ConnectEvidence(ctx context.Context, uri string) (*EvidenceStore, error) {
	client, err := mongo.Connect(options.Client().ApplyURI(uri).SetTimeout(30 * time.Second))
	if err != nil {
		return nil, fmt.Errorf("mongodb: connect: %w", err) // the URI (with credentials) is not included
	}
	db := "evidence"
	if cs, err := connstringDatabase(uri); err == nil && cs != "" {
		db = cs
	}
	s := &EvidenceStore{client: client, coll: client.Database(db).Collection("incidents")}
	if err := s.Ping(ctx); err != nil {
		_ = client.Disconnect(context.WithoutCancel(ctx))
		return nil, err
	}
	return s, nil
}

// Ping checks that MongoDB is reachable.
func (s *EvidenceStore) Ping(ctx context.Context) error {
	if err := s.client.Ping(ctx, nil); err != nil {
		return fmt.Errorf("mongodb: ping: %w", err)
	}
	return nil
}

// Close disconnects.
func (s *EvidenceStore) Close(ctx context.Context) error { return s.client.Disconnect(ctx) }

// Save upserts evidence documents: fields are replaced with the current values and
// timeline entries are added only if not already present, so saving the same
// batch twice changes nothing.
func (s *EvidenceStore) Save(ctx context.Context, writes []EvidenceWrite) error {
	if len(writes) == 0 {
		return nil
	}
	models := make([]mongo.WriteModel, 0, len(writes))
	for _, w := range writes {
		raw, err := bson.Marshal(w.Doc)
		if err != nil {
			return fmt.Errorf("mongodb: encode evidence: %w", err)
		}
		var set bson.D
		if err := bson.Unmarshal(raw, &set); err != nil {
			return fmt.Errorf("mongodb: encode evidence: %w", err)
		}
		set = slices.DeleteFunc(set, func(e bson.E) bool { return e.Key == "_id" })
		update := bson.D{{Key: "$set", Value: set}}
		if len(w.Timeline) > 0 {
			update = append(update, bson.E{Key: "$addToSet", Value: bson.D{{Key: "timeline", Value: bson.D{{Key: "$each", Value: w.Timeline}}}}})
		}
		models = append(models, mongo.NewUpdateOneModel().SetFilter(bson.D{{Key: "_id", Value: w.Doc.ID}}).SetUpdate(update).SetUpsert(true))
	}
	if _, err := s.coll.BulkWrite(ctx, models, options.BulkWrite().SetOrdered(false)); err != nil {
		return fmt.Errorf("mongodb: save evidence: %w", err)
	}
	return nil
}

// connstringDatabase returns the database named in a MongoDB URI path.
func connstringDatabase(uri string) (string, error) {
	cs, err := connstring.ParseAndValidate(uri)
	if err != nil {
		return "", err
	}
	return cs.Database, nil
}
