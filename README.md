# Vision One CREM - SWP virtual patching tools

`crem_ips_report.py` takes the vulnerabilities that Trend Vision One Cyber Risk Exposure
Management (CREM) reports per device, finds the matching computer in Server & Workload
Protection (SWP), and shows (and optionally assigns) the Intrusion Prevention (IPS) rules
that CREM lists for those CVEs.

For each device it reproduces the CREM "Vulnerability mitigation details" split:

| Column | Meaning |
| --- | --- |
| `assigned` | CREM-listed SWP rules already assigned to the computer |
| `recommended_to_assign` | In the SWP recommendation-scan results and not yet assigned (CREM "Recommended") |
| `optional` | Listed by CREM, neither assigned nor recommended (CREM "Optional") |
| `to_add` | What `--apply` would add, given `--rules` |
| `swp_status` | `ok`, `not in SWP` (in CREM only), `ambiguous (n matches)`, `error` |

Devices that appear in CREM but not in SWP are reported (`not in SWP`) and never modified.

## Requirements

- Python 3.8+ and `requests` (`pip install requests`)
- Vision One API key with Cyber Risk Exposure Management read access (and CREM credits on the tenant)
- SWP API key. Read-only is enough for reports; applying needs write access.

## Environment variables

| Variable | Example |
| --- | --- |
| `TMV1_TOKEN` | Vision One API key |
| `TMV1_BASE` | API URL for your region, e.g. `https://api.sg.xdr.trendmicro.com` (not the portal URL) |
| `SWP_API_KEY` | SWP API key |
| `SWP_BASE` | `https://workload.<region>.cloudone.trendmicro.com/api` |
| `SWP_AUTH` | `apikey` (default, Cloud One key, sent as `Authorization: ApiKey`) or `legacy` (legacy SWP key, sent as `api-secret-key`) |

A wrong key type typically shows up as an HTTP 500 from SWP, not a 401.
Keep keys in a `chmod 600` env file; never commit them (`.gitignore` excludes `.env`).

## Usage

```bash
python3 crem_ips_report.py --cve CVE-2024-38112          # one CVE, report only
python3 crem_ips_report.py --all-cves                    # every CVE with an SWP rule, report only
python3 crem_ips_report.py --cve CVE-2024-38112 --dump-v1   # inspect the raw Vision One data
python3 crem_ips_report.py --cve CVE-2024-38112 --hosts-file hosts.txt   # skip Vision One
```

Reports go to `reports/crem_ips_report_<CVE|ALL>_<time>.csv`, logs to `logs/`.

### Applying rules (writes to SWP)

Dry-run is the default. Nothing is written without `--apply`.

```bash
python3 crem_ips_report.py --all-cves --apply --only-host MYTESTHOST   # try on one host first
python3 crem_ips_report.py --all-cves --apply --rules recommended      # Recommended only
python3 crem_ips_report.py --all-cves --apply                          # asks you to type APPLY <n>
python3 crem_ips_report.py --all-cves --apply --yes                    # unattended, no prompt
```

- Rules are assigned at **computer** level and only **added**; existing rules are kept.
- The IPS module mode (off / detect / prevent) is never changed. In Prevent mode new rules
  enforce immediately; if the module is off, rules are assigned but not enforced (flagged in `note`).
- A before-image is saved to `reports/crem_ips_before_<time>.json`. Restore with
  `python3 crem_ips_report.py --rollback reports/crem_ips_before_<time>.json --apply`.
- Each change is read back and checked; the result is in the `apply_result` column.

## Housekeeping

At start-up the tool deletes its own log and report files older than `--retention-days`
(default 30, `0` = keep). Only files matching the tool's own names are touched.
Before-image files are never deleted automatically.

## Scheduling

Run unattended with `--apply --yes` (or report-only without them) from cron, systemd, launchd or
Windows Task Scheduler. Step-by-step examples for **macOS, Linux and Windows** are in
[docs/scheduling.md](docs/scheduling.md). The tool exits 0 even if some computers fail, so check the
`apply_result` column and the log after each run.

## Status and caveats

- Read paths (Vision One `GET /v3.0/asrm/vulnerableDevices`; SWP rule lookup, computer search,
  IPS assignments/recommendations, computer details) were checked against a live tenant.
- The write path (`POST /computers/{id}` with `intrusionPrevention.ruleIDs`) and rollback were
  tested against mocked responses; verify on one host before using broadly.
- CREM's `protectionRules[].product == "c1ws"` is treated as SWP. Rules from other products are
  listed in `v1_protection_rules` but not applied.
- Hostname matching is exact (full name, then short name). Devices SWP knows by another name
  show up as `not in SWP`.
- "Optional" is derived (CREM-listed rules that are neither assigned nor recommended); it is
  unreliable for computers without a recommendation scan (flagged in `note`).
- Not an official Trend Micro tool.
