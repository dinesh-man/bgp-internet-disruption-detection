package correlator

import (
	"fmt"
	"strings"
	"time"
)

// summarise writes an incident's plain-language report. It states what BGP data
// shows, never a cause: routing data alone cannot establish why prefixes
// disappeared, or prove that users lost connectivity.
func summarise(inc *incident, l Lookups) string {
	var b strings.Builder
	victim := describe(inc.asn, l)
	period := "from " + clock(inc.startedAt)
	if !inc.open {
		period = fmt.Sprintf("from %s to %s (%s)", clock(inc.startedAt), clock(inc.endedAt),
			inc.endedAt.Sub(inc.startedAt).Round(time.Minute))
	}

	switch inc.kind {
	case kindVisibility:
		fmt.Fprintf(&b, "%s lost visibility of ", victim)
		switch {
		case inc.networkPrefixes > 0 && inc.peak < inc.networkPrefixes:
			fmt.Fprintf(&b, "%d of its %d prefixes (%.0f%%) at peak, %s.",
				inc.peak, inc.networkPrefixes, 100*float64(inc.peak)/float64(inc.networkPrefixes), period)
		case inc.networkPrefixes > 0:
			// The normal size counts prefixes well seen in the latest snapshot, so a
			// network can lose more than that (e.g. prefixes announced since).
			fmt.Fprintf(&b, "%d prefixes at peak, at least all %d it normally announces, %s.", inc.peak, inc.networkPrefixes, period)
		default:
			fmt.Fprintf(&b, "%d prefixes at peak, %s.", inc.peak, period)
		}
		switch {
		case inc.open && inc.current > 0:
			fmt.Fprintf(&b, " %d %s still affected.", inc.current, plural(inc.current, "prefix is", "prefixes are"))
		case inc.open:
			b.WriteString(" All its prefixes are visible again; the incident closes if they stay visible for the quiet period.")
		}
		b.WriteString(" Cause not established; BGP visibility alone does not prove that users lost connectivity.")
	case kindHijack:
		fmt.Fprintf(&b, "Possible hijack or misconfiguration: %d %s of %s announced by %s, %s.",
			len(inc.anomalies), plural(len(inc.anomalies), "prefix", "prefixes"), victim, describe(inc.newOrigin, l), period)
		if counts := rpkiCounts(inc); counts != "" {
			fmt.Fprintf(&b, " RPKI: %s.", counts)
		}
		fmt.Fprintf(&b, " AS%d is not registered to the same organisation as AS%d. Cause not established.", inc.newOrigin, inc.asn)
	}
	if n := newNormal(inc); n > 0 {
		if inc.kind == kindVisibility {
			fmt.Fprintf(&b, " %d %s still not announced after 24 hours, as the newest RIS snapshot confirmed, and %s treated as withdrawn for good (the new normal) rather than as an outage.",
				n, plural(n, "prefix was", "prefixes were"), plural(n, "is", "are"))
		} else {
			fmt.Fprintf(&b, " For %d %s, AS%d has since become the usual origin and is treated as the new normal.",
				n, plural(n, "prefix", "prefixes"), inc.newOrigin)
		}
	}
	if inc.warming {
		b.WriteString(" The detector's state was still warming up, so treat this with lower confidence.")
	}
	return b.String()
}

func newNormal(inc *incident) int {
	n := 0
	for _, a := range inc.anomalies {
		if a.resolution == "new_normal" {
			n++
		}
	}
	return n
}

// describe renders "AS9249 (EXAMPLE-NET, IN)".
func describe(asn uint32, l Lookups) string {
	n := l.Get(asn)
	switch {
	case n.Name != "" && n.Country != "":
		return fmt.Sprintf("AS%d (%s, %s)", asn, n.Name, n.Country)
	case n.Name != "":
		return fmt.Sprintf("AS%d (%s)", asn, n.Name)
	default:
		return fmt.Sprintf("AS%d", asn)
	}
}

func rpkiCounts(inc *incident) string {
	count := map[string]int{}
	for _, a := range inc.anomalies {
		count[a.rpki]++
	}
	var parts []string
	for _, s := range []string{"invalid", "not_found", "unknown"} {
		if count[s] > 0 {
			parts = append(parts, fmt.Sprintf("%s for %d", strings.ReplaceAll(s, "_", " "), count[s]))
		}
	}
	return strings.Join(parts, ", ")
}

func clock(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
