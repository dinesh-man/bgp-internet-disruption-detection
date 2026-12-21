# Data sources

**RIS Live tells us *what is changing* in Internet routing. On its own it cannot tell us *who* is affected, *where*, whether the change is *unusual*, whether it is *legitimate*, or whether anyone can *verify* our conclusion.** Each additional source answers one of those questions.

New to the terms below? See [concepts.md](concepts.md).

## Overview

| # | Feed | Question it answers | Frequency | How we connect | Used by |
|---|---|---|---|---|---|
| 1 | RIS Live | What is changing right now? | Continuous (~2,400 msg/s) | WebSocket (push) | ingestor |
| 2a | RIS MRT snapshot (`bview`) | What did normal look like before the change? | Every 8 hours | HTTPS file download | detector |
| 2b | RIS MRT updates | Can others verify the result? Does detection work on real past incidents? | Every 5 minutes, archived for years | HTTPS file download | ingestor (replay) |
| 3 | RPKI via Routinator | Is the announcing network authorised? | ~10 minutes | Local HTTP to a Routinator container | detector |
| 4 | RIR delegation files | In which country is each address block registered? | Daily | HTTPS download → PostgreSQL | refdata → normalizer |
| 5 | RIPE NCC AS names (`asn.txt`) | Which organisation operates the network, and where is it registered? | Daily | HTTPS download → PostgreSQL | refdata → normalizer |

## 1. RIS Live — the live stream

- **What it is:** RIPE NCC's Routing Information Service runs about 25 route collectors worldwide. Hundreds of networks ("peers") send them their BGP messages. RIS Live forwards every message within seconds.
- **Frequency:** continuous. A 20-second sample measured about 2,400 messages per second (see [measurements](measurements/)).
- **How we consume it:** one long-lived WebSocket to `wss://ris-live.ripe.net/v1/ws/?client=<name>`. After connecting we send a subscribe message; an empty filter means "everything":

  ```json
  {"type": "ris_subscribe", "data": {}}
  ```

  We keep peer session events (`RIS_PEER_STATE`) as well as `UPDATE` messages: when a single peer's session drops, all its routes disappear at once, and that must not be mistaken for a real disruption. Messages arrive as JSON. A real (shortened) example:

  ```json
  {"type": "ris_message", "data": {
    "timestamp": 1797738571.51,
    "host": "rrc13.ripe.net",
    "peer": "195.208.208.147", "peer_asn": "28917",
    "type": "UPDATE",
    "path": [28917, 202365, 51559],
    "announcements": [{"next_hop": "195.208.208.147", "prefixes": ["2a03:2100:147::/48", "2a03:2100:145::/48"]}],
    "withdrawals": []
  }}
  ```

  Read as: *"Peer AS28917, via collector rrc13, says these prefixes are reachable along the path 28917 → 202365 → 51559; the last network, AS51559, is the origin."* If the connection drops, the ingestor reconnects with backoff. RIS Live disconnects clients that read too slowly, which is why the ingestor only reads and forwards (see [ADR-0001](adr/0001-why-kafka.md)).
- **Why we need it:** it is the only real-time source and drives every detection.
- **Reference:** [RIS Live manual](https://ris-live.ripe.net/manual/).

## 2. RIS MRT archives — the same data, saved as files

RIPE also stores everything its collectors hear as compressed files in MRT format, at `https://data.ris.ripe.net/rrcNN/YYYY.MM/`:

| File | Example name | Content | Cadence |
|---|---|---|---|
| Snapshot | `bview.20261219.0800.gz` | Every route every peer can see at that moment | 00:00, 08:00, 16:00 UTC |
| Updates | `updates.20261219.0805.gz` | All BGP messages in a five-minute window | Every 5 minutes |

- **How we consume them:** plain HTTPS downloads, decompressed and decoded as a stream (GoBGP's MRT parser), never loaded fully into memory.
- **Why we need the snapshot:** RIS Live only sends *changes*. To say *"310 peers could see this prefix, now only 12 can"*, the detector first needs the complete picture. It loads the latest snapshot at startup and then applies the live changes.
- **Why we need the update files:** **reproducibility and validation.** Anyone can download the same public files, replay them and obtain the same incident report. They also let us test detection against real past events, such as the Facebook outage of 4 October 2021.

## 3. RPKI via Routinator — who is allowed to announce what

- **What it is:** RPKI is a cryptographically signed registry maintained by the five RIRs. Each record (a ROA) states which network may announce which prefixes, e.g. *"AS64500 may announce 203.0.113.0/24"*.
- **How we consume it:** [Routinator](https://routinator.docs.nlnetlabs.nl/) (open source, NLnet Labs) runs as a container next to our services. It downloads and cryptographically validates all RPKI data itself, refreshing about every 10 minutes. The detector fetches Routinator's full list of validated entries over local HTTP and keeps it in memory, so checking an announcement never needs a network call. Each announcement is classified **valid**, **invalid** or **not found**.
- **Why we need it:** to separate a legitimate change (a network switching providers) from a suspicious one. A new origin that RPKI marks *invalid* is strong evidence of a hijack or misconfiguration.

## 4. RIR delegation files — which country

- **What it is:** each Regional Internet Registry publishes a daily file listing every address block and AS number it has delegated and the **country** it is registered to. Real example lines from APNIC:

  ```
  apnic|IN|ipv4|1.6.0.0|131072|20110331|allocated|A92C99E2
  apnic|IN|asn|2697|1|20020801|allocated|A91853D3
  ```

  Read as: *"131,072 IPv4 addresses starting at 1.6.0.0, and AS2697, are registered in India (IN)."*
- **Files:** `delegated-<rir>-extended-latest` from [RIPE NCC](https://ftp.ripe.net/pub/stats/ripencc/), [ARIN](https://ftp.arin.net/pub/stats/arin/), [APNIC](https://ftp.apnic.net/stats/apnic/), [LACNIC](https://ftp.lacnic.net/pub/stats/lacnic/) and [AFRINIC](https://ftp.afrinic.net/pub/stats/afrinic/) (format described by the [NRO](https://www.nro.net/about/rirs/statistics/)).
- **How we consume them:** the `refdata` job (a daily Kubernetes CronJob) downloads the five files in parallel, verifies each against the MD5 file the registry publishes next to it, checks the record counts against the file's own summary lines, and loads the IPv4 and IPv6 records into the `refdata.address_blocks` table, which the normalizer reads. AS-number records are not used: the AS names file below also carries each network's country.
- **Details handled:**
  - Only `allocated` and `assigned` records carry a country; `available` and `reserved` records are skipped.
  - IPv4 records give an address *count*, which is not always a power of two (about 3,500 records). Such ranges are split into exact prefixes — for example 768 addresses become a /23 and a /24.
  - A few delegated records are published without a country code (for example some exchange-point assignments); they are counted and skipped.
  - A prefix listed by more than one registry is kept once, preferring the most recent delegation.
- **Why we need it:** to turn *"these 400 prefixes vanished"* into *"networks registered in Country Z lost 38% of the country's visible address space"*.
- **Caveat:** this is the country of **registration**, not necessarily where the addresses are physically used. Reports state this explicitly.

## 5. AS names — which network

- **What it is:** RIPE NCC's [`asn.txt`](https://ftp.ripe.net/ripe/asnames/asn.txt), updated daily, lists every allocated AS number worldwide (about 124,000) with its short name, organisation and country. Real example lines:

  ```
  24560 AIRTELBROADBAND-AS-AP - Bharti Airtel Ltd., Telemedia Services, IN
  15169 GOOGLE - Google LLC, US
  ```
- **Why this source:** it is public, updated daily, needs no registration, and comes from the same organisation as the routing data. Alternatives considered: the CAIDA AS Organizations dataset (quarterly, separate terms of use) and the RIPEstat API (one request per network).
- **How we consume it:** downloaded by the same `refdata` job into the `refdata.networks` table.
- **Why we need it:** *"AS64500"* means nothing to a journalist; *"Example Telecom"* does.

### How a load works

All six files are downloaded and validated first; only then is the stored data replaced, in a single database transaction. If any file fails to download, fails its checksum or count checks, or would shrink a table below 90% of its current size, nothing is changed and the job exits with an error so the scheduler retries. Readers keep seeing the previous data until the new data is committed. If every file is identical to the one used by the latest load (same checksum), the job changes nothing and records no new run, so consumers only reload reference data when it actually changed.

Each load records, per source, in `refdata.load_runs`:

| Column | Meaning |
|---|---|
| `source_version` | The source's own version identifier, stored verbatim — formats differ: RIPE NCC uses Unix seconds, ARIN Unix milliseconds, APNIC/LACNIC/AFRINIC a `YYYYMMDD` date, and `asn.txt` (which has no serial) its HTTP `Last-Modified` date |
| `published_at` | When the source published the file (HTTP `Last-Modified`), in UTC — the uniform column to query and compare |
| `checksum`, `rows` | MD5 of the downloaded file and the rows loaded from it |

Every report can therefore be traced to the exact reference data it used.

A typical load takes about 15 seconds and stores roughly 337,000 address blocks (265,000 IPv4 and 71,000 IPv6) and 124,000 networks.

## How the sources combine into evidence

> **RIS Live:** "From 14:02, peers withdrew 400 prefixes originated by AS64500."
> **MRT snapshot:** "Normally 310 peers see them; now only 12." → *visibility loss*
> **AS names + RIR files:** "AS64500 is Example Telecom, registered in Country Z (38% of the country's addresses)."
> **RPKI:** "No unauthorised network took over these prefixes." → *withdrawn, not hijacked*
> **MRT updates:** "Anyone can replay these public files and obtain the same result."

| Evidence status | Supported by |
|---|---|
| **Observed** | RIS Live, MRT archives |
| **Assessed** | RIR files (country), AS names (who), RPKI (legitimacy), snapshot baseline (how unusual) |
| **Requires corroboration** | Not yet covered — whether traffic actually stopped |
| **Not established** | Cause and intent — never claimed automatically |

## Not covered (yet)

| Gap | Why routing data cannot answer it | Possible future source |
|---|---|---|
| Did traffic actually stop, or only routes? | A route can exist while traffic fails | [IODA](https://ioda.inetintel.cc.gatech.edu/) (Internet Outage Detection and Analysis) |
| Are specific websites or apps blocked? | Blocking can leave routes untouched | [OONI](https://ooni.org/) (Open Observatory of Network Interference) |
| Local outages (one street or town) | Global announcements cover large shared blocks | Out of scope |

## Terms of use and attribution

Each source has its own terms; this project only consumes public data and attributes it:

- RIS Live and MRT archives — RIPE NCC Routing Information Service.
- RIR delegation files — RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC (each file begins with its conditions of use).
- RPKI data — validated locally by Routinator (NLnet Labs); RPKI repositories are operated by the RIRs.
- AS names — RIPE NCC (`asn.txt`).

Terms are re-checked before publishing any derived dataset.
