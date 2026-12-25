# Concepts: how Internet routing works, and where it breaks

This page explains the ideas behind this project in plain language, using one everyday example: **a home user on an Airtel fibre connection**. No networking background is assumed.

> **Note:** network numbers and address blocks in the examples are illustrative (they use ranges reserved for documentation), not Airtel's real ones. The only real one is Google's `AS15169`.

## 1. Key terms

| Term | Full form | Plain meaning |
|---|---|---|
| **IP address** | Internet Protocol address | The address of a device on the Internet, e.g. `203.0.113.45` — like a house address |
| **Prefix** | — | A **block** of IP addresses, e.g. `203.0.113.0/24` — like a PIN code covering many houses |
| **AS / ASN** | Autonomous System / Autonomous System Number | One independently operated network (Airtel, Jio, Google, a university), identified by a number such as `AS64500` |
| **BGP** | Border Gateway Protocol | How networks tell each other *"send traffic for these prefixes through me"* |
| **Announcement / withdrawal** | — | A BGP message saying a prefix is reachable / no longer reachable |
| **Peer** | — | A network that shares its BGP view with a route collector |
| **Route collector** | — | A listening station that records what its peers announce (RIPE NCC runs about 25) |
| **RIPE NCC** | Réseaux IP Européens Network Coordination Centre | The organisation that runs the Routing Information Service used by this project |
| **RIS** | Routing Information Service | RIPE NCC's global network of route collectors, available live and as archives |
| **MRT** | Multi-threaded Routing Toolkit format | A standard binary file format for saving BGP data |
| **RPKI** | Resource Public Key Infrastructure | A signed registry of which network is allowed to announce which prefixes |
| **ROA** | Route Origin Authorization | One signed RPKI record, e.g. *"AS64500 may announce 203.0.113.0/24"* |
| **RIR** | Regional Internet Registry | The five organisations that allocate addresses and AS numbers: RIPE NCC, ARIN, APNIC, LACNIC, AFRINIC |

## 2. What is a prefix?

A prefix is a block of IP addresses written as `start/size`:

- `203.0.113.0/24` starts at `203.0.113.0`.
- `/24` means the first 24 of the address's 32 bits are fixed; the remaining 8 bits vary, giving 2⁸ = **256 addresses** (`203.0.113.0` to `203.0.113.255`).

The smaller the number after the slash, the bigger the block:

| Prefix size | Number of addresses |
|---|---|
| `/24` | 256 |
| `/16` | 65,536 |
| `/8` | about 16.7 million |

IPv6 works the same way with longer addresses, for example `2001:db8::/32`.

## 3. How prefixes, networks, names and countries relate

```
Example Telecom Ltd           organisation name     (AS names data)
  └── AS64500                 network number (ASN)
        ├── 203.0.113.0/24    prefixes it announces (RIS Live / MRT)
        ├── 198.51.100.0/24
        └── … often hundreds more
  registered in Country Z     country of registration (RIR files)
```

- One network announces **many** prefixes.
- The **name** belongs to the network, not to the prefix.
- Each prefix is normally announced by one network — its **origin**. If a *different* network suddenly announces it, that is an **origin change** and possibly a hijack.

BGP works **per prefix**, so this project works bottom-up: per prefix → per network → per country.

## 4. A normal evening

You are at home on Airtel fibre and open YouTube.

1. **You get an address.** Your router receives an IP address, say `203.0.113.45`, from one of Airtel's prefixes, `203.0.113.0/24`, shared with about 255 other homes.
2. **Airtel is a network (AS).** Airtel's network has its own number, say `AS64500`. Google (YouTube) is another network, `AS15169`. The Internet is roughly 75,000 such networks connected to each other.
3. **BGP connects them.** Each network announces what it serves, and the announcements spread worldwide:
   - Airtel: *"To reach `203.0.113.0/24` (you), send traffic to me, AS64500."*
   - Google: *"To reach YouTube's addresses, send traffic to me, AS15169."*
4. **Your video plays.** Your request goes Airtel → Google; the video comes back Google → Airtel → you. **Both directions work only because both announcements exist.** If the world forgets Airtel's announcement, YouTube's reply has nowhere to go.
5. **Where RIPE RIS comes in.** Hundreds of networks worldwide share what they hear with RIPE's route collectors. On a normal day RIS can see: *"`203.0.113.0/24` is reachable via AS64500, seen by 310 peers."* The periodic snapshot file records this **normal** state.

## 5. Four bad evenings — and what this project does

### Scenario A — Airtel makes a configuration mistake

- **What you experience:** the Internet is dead. Restarting the router does not help; neighbours are affected too.
- **What happened:** a faulty configuration change made Airtel **withdraw** the announcements for 400 of its prefixes. The world "forgets" how to reach you. (This is the same kind of failure that took Facebook offline in October 2021.)
- **What BGP shows:** a flood of *withdrawn* messages for Airtel's prefixes.
- **What the pipeline does:**

| Time (UTC) | Step |
|---|---|
| 14:02:00 | An Airtel engineer pushes the faulty configuration |
| 14:02:05 | Peers around the world report the withdrawals; **RIS Live** streams them |
| 14:02:05 | **ingestor** receives the messages and publishes them to `routing.raw` within a second |
| 14:02:06 | **normalizer** splits them into one record per prefix and labels them *"AS64500, Example Telecom, registered in India"* |
| 14:02:10 | **detector** sees `203.0.113.0/24` fall from 310 visible peers to 12 compared with the snapshot → *visibility loss*. RPKI check: no other network took the prefix over |
| 14:04:00 | **correlator** sees 400 prefixes of the same network affected within two minutes → opens **one incident**, stores the supporting messages as evidence |
| 14:05 | Report: *"AS64500 (India) lost visibility for 94% of its prefixes from 14:02 UTC, seen by 298 of 310 peers. No unauthorised announcements (RPKI). Cause: not established. Connectivity impact: requires corroboration."* |
| 15:10 | Announcements return, visibility recovers, the incident closes with a complete timeline |

- **What this solves:** a fast, independent, evidence-backed answer to *"Is it just me or is my ISP down? How big is it? Since when?"* — reproducible by anyone from RIPE's public archives.

### Scenario B — someone else announces Airtel's (or your bank's) addresses: a hijack

- **What you experience:** sites fail or are slow; in the worst case traffic to your bank or payment service goes to the wrong network.
- **What happened:** another network, say `AS64511`, by mistake or deliberately announces *"send `203.0.113.0/24` to me"*, and part of the world believes it.
- **What BGP shows:** the same prefix with a **different origin network**.
- **What the pipeline does:** the detector flags an **origin change** and checks RPKI → **invalid**, because `AS64511` is not authorised. Report: *"Possible hijack or misconfiguration: prefix of AS64500 announced by unauthorised AS64511, seen by 40% of peers."*
- **A sneakier variant — a sub-prefix:** instead of the whole `203.0.112.0/22`, `AS64511` announces a smaller piece, `203.0.114.0/24`. Routers always prefer the most specific route, so traffic for that piece goes to `AS64511` everywhere the announcement is accepted. The detector flags a **sub-prefix announced by a different origin** than the block it falls inside.
- **What this solves:** separating a legitimate routing change from a suspicious one, backed by cryptographically signed authorisation data.

**Two legitimate cases are never reported** (each anomaly records the result of both checks):

| Case | Example | Why it is normal |
|---|---|---|
| **RPKI says the new origin is authorised** | The address holder published *"AS64511 may announce `203.0.114.0/24`"* | The owner of the addresses signed off on it — for example a new provider, or a DDoS-protection service announcing on the owner's behalf |
| **The usual origin appears in the route's path** | Path `3356 64500 64511`: the route to `AS64511` passes through `AS64500` | `AS64511` is a customer of `AS64500` and reaches the Internet through it — ISPs announce their customers' blocks like this all the time |

Everything else is reported with its RPKI result as evidence: **invalid** (a rule exists and this network breaks it — strong evidence of a hijack or mistake), **not found** (no rule published, as for about half the Internet — unconfirmed) or **unknown** (the validator was still syncing).

### Scenario C — a fibre cut or power failure in your area

- **What you experience:** no Internet, but only in your locality.
- **What happened:** a cable was cut near your building. Airtel's global announcements are untouched because they cover large blocks shared by many areas.
- **What BGP shows:** usually **nothing**.
- **What the pipeline does:** it **does not detect this**. Local outages need traffic-level measurements (for example IODA), which are outside the current scope. This is a documented limitation — the project works at network and country level, not street level.

### Scenario D — a government orders a regional Internet shutdown

- **What you experience:** no Internet (or no mobile data) for everyone around you, for example during protests or exams.
- **What happened:** depending on how ISPs implement the order:
  - **D1 — routes withdrawn:** several ISPs withdraw the prefixes serving the region. **Visible in BGP.**
  - **D2 — traffic blocked inside the ISPs:** routes stay announced but traffic is dropped, or specific apps are blocked. **Not visible in BGP.**
- **What the pipeline does:**
  - **D1:** detects that *several networks registered in the same country lost visibility at the same time* — a pattern unusual for an accident. Report: *"Simultaneous visibility loss across 3 networks registered in India from 10:00 UTC. Cause: not established."* The project **never** claims "government shutdown"; it provides verifiable technical evidence that journalists and digital-rights groups can connect with orders and reports.
  - *Seen in the live data:* on 22 December, 8 of the 17 networks registered in Chad — including Airtel Tchad and Millicom Chad — lost visibility within the same few seconds. BGP cannot tell whether an international link failed or the networks were ordered offline, and the report does not guess; it records which networks, how much of the country's address space, when, and with what evidence.
  - **D2:** not detectable from routing data, and the report says so. Measurements such as OONI and IODA are needed.
- **What this solves:** independent, reproducible technical evidence for routing-level shutdowns — most valuable when a shutdown is denied.

## 6. Summary

| Scenario | What you experience | Visible in BGP? | What this project reports |
|---|---|---|---|
| A. ISP configuration mistake | Internet down | **Yes** (withdrawals) | "Network lost 94% visibility from 14:02; cause not established" |
| B. Hijack | Failures, misrouted traffic | **Yes** (origin change) | "Unauthorised network announcing the prefix (RPKI invalid)" |
| C. Local fibre cut | Only your area down | **Usually no** | Not detected — stated limitation |
| D1. Shutdown by withdrawing routes | Region offline | **Yes** | "Several networks in the country lost visibility simultaneously" — evidence, no accusation |
| D2. Shutdown by blocking inside ISPs | Region or apps offline | **No** | Not detected — requires corroboration from other measurements |

**The part of the problem this project solves:** for disruptions that appear in Internet routing (A, B, D1), it gives anyone — a user, a journalist, a researcher — a fast, evidence-backed and reproducible answer to *what happened, to which network, in which country, since when, how widely, and what is not proven*. It is explicit about the cases that need other kinds of measurement (C, D2).

Next: [data sources](data-sources.md) — which feeds provide each piece of this evidence.
