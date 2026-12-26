# Validation against historical events

The live pipeline produces incidents, but live data has no answer key: nothing says which incidents are right. So real past events whose course is publicly documented are replayed through the pipeline — like testing a smoke detector with a test flame — to check two things:

1. **Detection:** the pipeline raises the incidents everyone knows happened, at about the documented time and scale.
2. **Reproducibility:** replaying the same data again gives exactly the same incidents and the same evidence (identical SHA-256 content hashes), so anyone can verify a report by re-running it.

How it works — isolated replay topics, databases and services, the safety check, backpressure — is in the [architecture](architecture.md#replay-and-validation).

## Running it

```bash
make up                          # the live stack (images are shared with the replay)
make replay EVENT=egypt-2011     # replay, then check; run again to check reproducibility
make replay-clean                # delete replay data (live data is never touched)
```

Each event has two files in [`validation/events/`](../validation/events/): the replay window (`<event>.env`: snapshot time, start, end, collectors) and the expectations (`<event>.json`: what must be found, with sources). Results are written to [`validation/results/`](../validation/results/).

## Results

| Event | What it tests | Expected | Found | Reproducible |
|---|---|---|---|---|
| **Egypt, 27 Jan 2011** — the government's Internet shutdown | Country incident | Country incident for EG from ~22:12 UTC; Telecom Egypt, Link Egypt, Etisalat Misr losing visibility | **PASS 4/4.** Country incident from **22:13:08** (+68 s): **20 networks, 2,435 prefixes = 87%** of Egypt's normally announced prefixes. Telecom Egypt 808 of 826 prefixes (98%) from 22:13; Link Egypt all 749 from 22:19; Etisalat Misr 631 of 643 (98%) from 22:25 | **Yes** — all 140 incidents identical |
| **YouTube / Pakistan Telecom, 24 Feb 2008** — AS17557 announced 208.65.153.0/24, a piece of YouTube's 208.65.152.0/22 | Sub-prefix hijack | Possible hijack of AS36561 by AS17557 from 18:47:45 UTC, including 208.65.153.0/24 | **PASS.** From **18:47:59** (+14 s) to 21:02 UTC (2 h 14 min) — matching the documented ~two hours | **Yes** — all 51 incidents identical |
| **Facebook, 4 Oct 2021** — AS32934 withdrew its DNS prefixes | Visibility loss of a large network | AS32934 losing visibility from ~15:39 UTC | **PASS** (after a rule change, below). The detector saw the first prefixes vanish at **15:42:32** and 43 at once by 15:52 — **13% of Facebook's 330 prefixes**, IPv4 and IPv6; they returned from 21:02. The incident opened at **15:51:59**, when the 30th prefix went (the first wave, 23 prefixes, was below the threshold; the evidence lists all of them with their own times) | **Yes** — all 394 incidents identical |

Example reports, exactly as produced:

> *"20 networks registered in EG lost visibility at about the same time — their incidents began within 22m31s of each other, from 2011-01-27 22:13 UTC. Together they lost visibility of 2435 prefixes, 87% of the 2796 the country's networks normally announce. Networks: AS15475 (Nile Online, EG); AS24863 (Link Egypt (Link.NET), EG); … Cause not established; BGP visibility alone does not prove that users lost connectivity."*

> *"Possible hijack or misconfiguration: 1 prefix of AS36561 (YOUTUBE, US) announced by AS17557 (PKTELECOM-AS-PK, PK), from 2008-02-24 18:47 UTC to 2008-02-24 21:02 UTC (2h14m0s). RPKI: unknown for 1. AS17557 is not registered to the same organisation as AS36561. Cause not established."*

> *"AS32934 (FACEBOOK, US) lost visibility of 47 of its 330 prefixes (14%) at peak, from 2021-10-04 15:51 UTC. … Cause not established; BGP visibility alone does not prove that users lost connectivity."*

**Scale of the replays** (on a laptop, alongside the live pipeline): Egypt — 14 collectors, 143 full-table peers, 10 hours of history, 4.7 million BGP messages, under 5 minutes. YouTube — 17 collectors, 118 full-table peers, 6.5 hours, 4.3 million messages, about 4 minutes. Facebook — 4 collectors, 321 full-table peers, 14.5 hours, about 140 million messages; 1 h 47 min the first time (bound by RIPE's ~3 MB/s for 3.8 GB of snapshots and 3.5 GB of update files), 26 minutes once cached. While Facebook replayed, the live detector briefly fell 11 minutes behind and caught up within a minute — the two pipelines share one broker.

## What validation found and fixed

The first runs failed — which is what validation is for. Each failure was a real problem, also affecting the live pipeline in some cases:

| Finding | Cause | Fix |
|---|---|---|
| **YouTube 2008: nothing detected at all** (0 incidents from 11.6 million events) | "Full-table peer" meant seeing 90% of the *largest* table; one 2008 peer exported 488,957 IPv4 prefixes, twice everyone else's ~250,000, so only that peer qualified | Compare with the **10th-largest** table: 118 full-table peers in 2008; live unchanged (320 → 321) |
| **The same replay gave different results twice** (hijack start 18:48:08 vs 18:48:09, different incident sets) | The 60-second holds were checked once per batch of Kafka records, so the outcome depended on where batches ended; with six partitions, events of different peers also interleaved differently | Holds end at **exact scheduled times** (deadline heap, ties broken by prefix); quiet incidents close before each anomaly; replay topics use **one partition** |
| **Egypt 2011: only 30 of ~140 peers** | Most collectors' 16:00 snapshot of January 2011 is named "15:59" | Try the minute before and after |
| **Telecom Egypt dated from 16:58, five hours early** | The incident started at its earliest open anomaly — 16 prefixes (2%) lost in the afternoon, unrelated to the shutdown | Incidents start when the network-level rule **first held** |
| **Facebook 2021: the detector saw it, but no incident** | Facebook withdrew 43 of its 330 prefixes at once (13%) — the ones serving its DNS, which took Facebook, Instagram and WhatsApp offline. The big-network rule needed at least 50 prefixes | Big-network rule lowered to **at least 30 prefixes and 10%**; measured on 24 hours of live anomalies, about 2% more incidents |
| *(found while preparing replays)* A partition racing ahead could close another partition's incidents early | One watermark across all partitions | A watermark **per partition** |
| *(found while preparing replays)* Country incidents depended on when the once-a-minute rollup ran | Only open network incidents were considered | The rule uses the incidents' own times, open or closed |

## Regression tests in CI

The replays take minutes to an hour and need the whole stack, so CI also checks detection on every commit with small excerpts of two of the events ([`validation/fixtures/`](../validation/fixtures/), 2.7 MB, cut from the archive with `cmd/excerpt`): the YouTube block with every more specific announced inside it, and 60 prefixes of each of four Egyptian networks, each plus the 200 most widely seen prefixes. Golden-file tests run them through the detector and the correlator with the default rules in well under a second; besides matching the reviewed golden files, they check the documented expectations — the YouTube hijack (*"1 prefix of AS36561 (YOUTUBE, US) announced by AS17557 (PKTELECOM-AS-PK, PK), from 2008-02-24 18:48 UTC"*) and Egypt's country incident (*"4 networks registered in EG … 97% of the 238"* prefixes in the excerpt) with Telecom Egypt, Link Egypt and Etisalat Misr. How the tests work: [architecture](architecture.md#8-testing).

## Limitations

- **Reference data is today's:** network names, organisations and countries come from the current registry; for old events a network may have been named differently or registered elsewhere.
- **No RPKI for history:** today's RPKI records would misjudge old announcements (RPKI did not exist in 2008), so replayed origins are RPKI unknown.
- **Detection delay:** an incident opens when the network-level rule first holds — for Facebook 13 minutes after the outage began, because the first wave of withdrawals was below the threshold; the earlier prefixes are in the evidence with their own times. Prefix-level anomalies follow about a minute after a withdrawal (the 60-second hold).
- **Facebook uses 4 of 23 collectors** (~7 GB instead of ~18 GB of downloads); fewer peers than a full replay, but the four largest.
- **Replays use one partition per topic** for an exact order; the live pipeline's six partitions are aligned within seconds, so live results can differ from a replay by those seconds.

Data: RIPE NCC Routing Information Service (RIS), <https://data.ris.ripe.net>.
