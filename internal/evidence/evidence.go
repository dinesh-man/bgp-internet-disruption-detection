// Package evidence defines incident evidence documents — written by the
// correlator to MongoDB, served and verified by the API — and their content hash.
package evidence

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// KindCountry is the incident kind whose subject is a country.
const KindCountry = "country_visibility_loss"

// Document is an incident's evidence document in MongoDB: everything the report
// is based on, in one document that grows as the incident evolves and is read
// whole. Its content hash is also stored with the incident in PostgreSQL.
type Document struct {
	ID               string       `bson:"_id"`
	Kind             string       `bson:"kind"`
	Status           string       `bson:"status"`
	Network          *NetworkInfo `bson:"network,omitempty"`
	NewOrigin        *NetworkInfo `bson:"new_origin,omitempty"`
	Country          string       `bson:"country,omitempty"`
	StartedAt        time.Time    `bson:"started_at"`
	EndedAt          *time.Time   `bson:"ended_at,omitempty"`
	Rules            Rules        `bson:"rules"`
	NetworkPrefixes  int          `bson:"network_prefixes"`
	AffectedPrefixes int          `bson:"affected_prefixes"`
	CurrentPrefixes  int          `bson:"current_prefixes"`
	PeakPrefixes     int          `bson:"peak_prefixes"`
	Prefixes         []Prefix     `bson:"prefixes,omitempty"`
	Members          []Member     `bson:"members,omitempty"`
	Summary          string       `bson:"summary"`
	ContentHash      string       `bson:"content_hash"`
	UpdatedAt        time.Time    `bson:"updated_at"`
	ExpiresAt        *time.Time   `bson:"expires_at,omitempty"` // TTL index: removed after this time
}

// NetworkInfo identifies a network with its registered details.
type NetworkInfo struct {
	ASN     uint32 `bson:"asn" json:"asn"`
	Name    string `bson:"name,omitempty" json:"-"`
	Org     string `bson:"org,omitempty" json:"-"`
	Country string `bson:"country,omitempty" json:"-"`
}

// Rules records the rules an incident was decided with.
type Rules struct {
	Share         float64 `bson:"share" json:"share"`
	MinPrefixes   int     `bson:"min_prefixes" json:"min_prefixes"`
	LargePrefixes int     `bson:"large_prefixes" json:"large_prefixes"`
	LargeShare    float64 `bson:"large_share" json:"large_share"`
	QuietMinutes  float64 `bson:"quiet_minutes" json:"quiet_minutes"`
	Country       string  `bson:"country,omitempty" json:"country,omitempty"`
}

// Prefix is one prefix-level anomaly of an incident.
type Prefix struct {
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

// Member is a network incident that is part of a country incident.
type Member struct {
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

// ContentHash is the SHA-256 of the evidence in a fixed, canonical form: the
// facts and measurements only — not names (reference data can change), report
// text or bookkeeping times — so replaying the same data yields the same hash.
func ContentHash(e Document) string {
	canon := struct {
		Kind      string       `json:"kind"`
		Network   *NetworkInfo `json:"network,omitempty"`
		NewOrigin *NetworkInfo `json:"new_origin,omitempty"`
		Country   string       `json:"country,omitempty"`
		StartedAt time.Time    `json:"started_at"`
		EndedAt   *time.Time   `json:"ended_at,omitempty"`
		Rules     Rules        `json:"rules"`
		Size      int          `json:"network_prefixes"`
		Prefixes  []Prefix     `json:"prefixes,omitempty"`
		Members   []Member     `json:"members,omitempty"`
	}{e.Kind, e.Network, e.NewOrigin, "", e.StartedAt.UTC(), e.EndedAt, e.Rules, e.NetworkPrefixes, e.Prefixes, e.Members}
	if e.Kind == KindCountry {
		canon.Country = e.Country // the country is the subject, not reference data about a network
	}
	b, err := json.Marshal(canon)
	if err != nil {
		panic(fmt.Sprintf("evidence is always serialisable: %v", err))
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Stored is a document as read back, with the timeline the correlator adds to it.
type Stored struct {
	Document `bson:",inline"`
	Timeline []TimelineEntry `bson:"timeline"`
}
