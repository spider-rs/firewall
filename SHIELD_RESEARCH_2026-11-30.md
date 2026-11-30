# Shield Research — 2026-11-30

Weekly blocklist source audit for `spider_firewall`. Checked for new domain/host feeds
and IPv4/CIDR threat feeds not already in `build.rs`.

---

## 🚨 Critical Maintenance Alert

### abuse.ch Auth-Key required since 2025-06-30 — existing sources silently broken

**Affected sources in `build.rs`:**

| Tier | URL in build.rs | Status |
|------|-----------------|--------|
| Medium | `https://threatfox.abuse.ch/downloads/hostfile/` | ❌ 401/403 since 2025-06-30 |
| Large  | `https://urlhaus.abuse.ch/downloads/hostfile/`   | ❌ 401/403 since 2025-06-30 |

Since 2025-06-30, abuse.ch requires an `Auth-Key` header (or URL-path token as of
2026-08-07) for all bulk download endpoints. Both sources above are fetched non-fatally
(`fetch_text_opt`), so the build does not break — it silently emits a warning and
contributes **zero entries** from these sources. This has been the case for approximately
17 months.

**What this means:**
- Medium-tier builds are missing all ThreatFox domain IOCs (Cobalt Strike, Emotet,
  QakBot, njRAT, AsyncRAT, and other C2/distribution domains from the community platform).
- Large-tier builds are missing the full URLhaus malware-hosting host file (note: the
  *small-tier* `malware-filter.gitlab.io/malware-filter/urlhaus-filter-domains.txt`
  mirror still works without auth and continues to contribute).

**Recommended fix:**
Add a `SPIDER_FIREWALL_ABUSECH_AUTH_KEY` env var. When set, pass it as:
- Pre-2026-08-07 style: HTTP header `Auth-Key: <key>`
- URL-path style (2026-08-07+): insert key before path segment, per abuse.ch docs

A free personal Auth-Key is available at <https://auth.abuse.ch/> without charge.
The CC0 license on both feeds is unaffected by authentication changes.

Alternatively, for the large-tier URLhaus source only: check whether
`malware-filter.gitlab.io` publishes a full (not just the filtered domains-only subset)
URLhaus hosts mirror without auth requirement. The existing small-tier mirror
(`urlhaus-filter-domains.txt`) is already a filtered subset; a full hosts file
would be a separate path.

---

## New Source Candidates Evaluated

### Evaluated & Rejected

| Candidate | Rejection Reason |
|-----------|-----------------|
| **Spamhaus EDROP** (`edrop.txt`) | Merged into DROP.txt on 2024-04-10; file is now a stub. Already covered by existing Spamhaus DROP source. |
| **abuse.ch SSLBL IPs** | Aggressive IP list deprecated 2025-01-03. Standard SSLBL IP list requires Auth-Key (see above). |
| **DShield/ISC top-20 `/24` subnets** | File header states CC BY-NC-SA 2.5 — non-commercial license. Hard gate failure. |
| **blocklist.de** (Abusix-owned fail2ban IPs) | License not clearly commercial-OK; now operated by Abusix (commercial entity). Cannot confirm commercial use permitted. |
| **CINS Army** (`cinsarmy.com`) | Described as a subset of commercial Sentinel IPS product; no explicit commercial-use license grant found. |
| **stamparm/blackbook** (malware C2 domains) | Public Domain license ✓; plain text ✓; but **last commit 2025-06-12** — 18 months stale as of this run. Fails 3-month maintenance gate. |
| **OSINT Digitalside IT-Threat-Intelligence** (`latestdomains.txt`) | MIT license ✓; but only **133 entries** (too small to add value) and file header shows generation timestamp of **2024-10-18** — over 13 months stale. |
| **botvrij.eu IOC domain list** (`ioclist.domain.simple`) | Host unreachable from this session's network policy. License not independently verified. Cannot confirm active maintenance or commercial terms. |
| **ViriBack C2 Tracker** | Offline/dead since approximately spring 2023. Multiple sources confirm the site is broken. |
| **pup-filter** (curben/malware-filter) | Upstream source (malware-discoverer by Zhouhan Chen) is "All rights reserved" — not commercially redistributable. Hard gate failure. |
| **GlobalAntiScamOrg-blocklist** (elliotwutingfeng, BSD-3-Clause) | Contains wildcards over `*.cloudfront.net`, `*.amazonaws.com` and other major CDN/cloud ranges in the file. Hard gate failure (CDN false-positive risk). |
| **Badd-Boyz-Hosts** (Mitchell Krog) | File header states "You are free to copy and distribute this file for **non-commercial uses**." Hard gate failure. |
| **PhishStats** | JSON/CSV API primarily; plain-text access unclear. License not explicitly commercial-OK in public docs; API key required. |
| **StopForumSpam toxic domains** | License text is ambiguous for commercial use; forum moderators interpret it as "no reselling the data/service", but the formal terms were not verifiable and appear to have been in revision. Too uncertain. |
| **emberstack/threat-feed** | MIT license ✓; plain text ✓; but the Generic feed is 1.7 MB (~400–700 k entries), mixing ads/tracking/adult/gambling/malware with no per-entry category, making correct routing into the category buckets impossible. The `ThreatFeed.Domains.Malware.txt` category file returns HTTP 404. |
| **IPFire DBL** | CC BY-SA 4.0 — the ShareAlike clause creates a GPL-style "viral" condition for derived works. Embedding CC BY-SA data in a commercial Rust crate at build time is legally risky; the FST binary image of the feed may be considered a derivative work. Flagged as incompatible pending legal review. |
| **ThreatMon Daily C2 Feeds** | Free tier is capped at **top 50 indicators per day** — too sparse for meaningful coverage. Last confirmed update in the feed archive: August 2025 (3+ months between confirmed data points). |
| **C2IntelFeeds** (drb-ra) | CSV format only (not plain text domains). License not publicly stated in repo; no commercial-use grant found. |
| **rescure.me malicious domain blacklist** | Host unreachable from this session's network policy. Cannot verify content, license, or maintenance. |
| **netapi.com compromised-urls** | Host unreachable from this session's network policy. Cannot verify content, license, or maintenance. |
| **DShield/ISC SSLBL** | Same CC BY-NC-SA 2.5 issue as top-20 list. |
| **OpenPhish community feed** | "All rights reserved" per feed aggregator metadata. Hard gate failure. |
| **Phishing Army Extended** | CC BY-NC 4.0 — explicitly non-commercial. Hard gate failure. |
| **CrowdSec community IP blocklist** | Requires account; license terms tie to CrowdSec service usage; commercial deployment unclear. |
| **GreyNoise community** | Requires account/API key; commercial deployment requires paid tier. |

### Evaluated but Could Not Verify (Network Restrictions)

The following hosts were blocked from DNS resolution in this session's network policy.
They remain worth checking in a less-restricted environment:

- `botvrij.eu` (IOC domain list)
- `rescure.me` (FruxLabs malicious domain blacklist — Public Domain if live)
- `netapi.com` (compromised-urls daily feed — format and license TBD)
- `malware-filter.gitlab.io` (could not verify whether a full URLhaus hosts mirror exists
  at a different path than the filtered `urlhaus-filter-domains.txt` already in build.rs)

---

## Result

**No new sources added this week.** All 20+ evaluated candidates failed at least one
hard gate (license, maintenance, false-positive risk, or format).

**Primary actionable item:** Fix the abuse.ch Auth-Key breakage (see Critical
Maintenance Alert above). Both affected sources fetch non-fatally, so builds have
been succeeding silently with zero entries from these sources since 2025-06-30.

---

*Generated by scheduled maintenance agent — 2026-11-30 13:14 UTC*
