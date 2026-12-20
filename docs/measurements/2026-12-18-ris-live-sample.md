# RIS Live throughput — initial 20-second sample

- **Date:** 2026-12-18
- **Purpose:** check that the live feed is large and continuous enough to justify a streaming architecture before any code was written ([ADR-0001](../adr/0001-why-kafka.md)).

## Method

The full RIS Live stream (all collectors, all message types) was read over HTTP for 20 seconds and its lines and bytes counted:

```bash
curl -sN --max-time 20 "https://ris-live.ripe.net/v1/stream/?format=json&client=<name>" | wc -lc
```

## Result

| Metric | Value |
|---|---|
| Messages in 20 s | 48,305 |
| Bytes in 20 s | 32,737,317 (≈32.7 MB) |
| Average rate | **≈2,400 messages/s** |
| Average bandwidth | **≈1.6 MB/s** |
| Extrapolated per day | ≈200 million messages, ≈140 GB of JSON |

## Caveats

- One short sample; the rate varies through the day and bursts during large routing events.
- The default stream includes the `raw` hex-encoded BGP message in every record, which inflates byte counts.
- Includes connection start-up time, so the true average is slightly higher.

## Next

Step 1 replaces this with a **24-hour measurement** taken by the ingestor's own metrics (messages/s, bytes/s, per-type counts, unique prefixes and peers, burst-to-average ratio, reconnect gaps), which will also set the Kafka partition counts.
