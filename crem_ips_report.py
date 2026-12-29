#!/usr/bin/env python3
"""
CREM CVE -> SWP IPS rule report (READ-ONLY, makes no changes to Vision One / SWP).

For a CVE, lists affected devices from Vision One CREM, finds the matching
computer in Server & Workload Protection (SWP), and writes a CSV with:
  - assigned               rules for this CVE already assigned
  - recommended_to_assign  Recommended rules (from the recommendation scan)
  - optional               CVE rules that are neither assigned nor recommended

Env vars:
  TMV1_TOKEN   Vision One API key (Cyber Risk Exposure Management read)
  TMV1_BASE    Vision One API base for your region, e.g. https://api.xdr.trendmicro.com
  SWP_API_KEY  Server & Workload Protection API key (Read-only role is enough)
  SWP_BASE     e.g. https://workload.<region>.cloudone.trendmicro.com/api
  SWP_AUTH     apikey (default, Cloud One key) or legacy (legacy SWP key, sent as api-secret-key)

Apply (WRITES to SWP - dry-run unless --apply):
  --all-cves          use every CVE in CREM that has an SWP (c1ws) rule, instead of one --cve
  --rules all|recommended|optional   which rules to add (default: all)
  --apply             really assign the rules (asks you to type APPLY <n>; --yes skips the prompt)
  --only-host NAME    limit to these hosts (repeatable)
  Only ADDS rules to each computer (existing rules kept), never changes the IPS module
  mode (off/detect/prevent). A before-image is saved to <out-dir>/crem_ips_before_<time>.json;
  restore with  --rollback <that file> --apply.  Needs an SWP key with write access.

Housekeeping:
  Logs go to   <log-dir>/crem_ips_<timestamp>.log
  Reports go to <out-dir>/crem_ips_report_<CVE>_<timestamp>.csv
  At start-up, files matching those two patterns (and only those) in those two
  folders that are older than --retention-days are deleted. 0 disables cleanup.

Usage:
  python3 crem_ips_report.py --cve CVE-2024-38112
  python3 crem_ips_report.py --cve CVE-2024-38112 --dump-v1        # inspect V1 fields first
  python3 crem_ips_report.py --cve CVE-2024-38112 --hosts-file hosts.txt   # skip V1
  python3 crem_ips_report.py --housekeep-only --retention-days 14
"""
import argparse
import csv
import datetime as dt
import json
import logging
import os
import re
import sys
import time

import requests

TIMEOUT = 60
SWP_PRODUCT = "c1ws"  # CREM protectionRules[].product value for Server & Workload Protection
MAX_ATTEMPTS = 4
LOG_PATTERN = re.compile(r"^crem_ips_\d{8}_\d{6}\.log$")
REPORT_PATTERN = re.compile(r"^crem_ips_report_(CVE-\d{4}-\d{4,}|ALL)_\d{8}_\d{6}\.csv$")
CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")

log = logging.getLogger("crem_ips")


def env(name):
    v = os.environ.get(name)
    if not v:
        sys.exit(f"Missing environment variable: {name}")
    return v.rstrip("/") if name.endswith("BASE") else v


# ------------------------------------------------------------- housekeeping
def housekeep(folder, pattern, retention_days):
    """Delete our own old files (name matches pattern, regular file, older than N days)."""
    if retention_days <= 0 or not os.path.isdir(folder):
        return 0
    cutoff = time.time() - retention_days * 86400
    removed = 0
    for name in os.listdir(folder):
        path = os.path.join(folder, name)
        if not pattern.match(name) or os.path.islink(path) or not os.path.isfile(path):
            continue
        try:
            if os.path.getmtime(path) < cutoff:
                os.remove(path)
                removed += 1
                log.info("housekeeping: removed %s", path)
        except OSError as e:
            log.warning("housekeeping: cannot remove %s: %s", path, e)
    return removed


def secure(path):
    try:
        os.chmod(path, 0o600)  # reports/logs contain host names
    except OSError:
        pass


def setup_logging(log_dir, stamp, verbose):
    os.makedirs(log_dir, exist_ok=True)
    log.setLevel(logging.DEBUG)
    fmt_ = logging.Formatter("%(asctime)s %(levelname)s %(message)s")
    path = os.path.join(log_dir, f"crem_ips_{stamp}.log")
    fh = logging.FileHandler(path, encoding="utf-8")
    fh.setFormatter(fmt_)
    fh.setLevel(logging.DEBUG)
    ch = logging.StreamHandler()
    ch.setFormatter(logging.Formatter("%(message)s"))
    ch.setLevel(logging.DEBUG if verbose else logging.INFO)
    log.addHandler(fh)
    log.addHandler(ch)
    secure(path)
    return path


# --------------------------------------------------------------------- http
def http(method, url, retry_5xx=True, **kw):
    """requests wrapper: retries on 429 / 5xx / connection errors; never logs headers."""
    last = None
    for attempt in range(1, MAX_ATTEMPTS + 1):
        try:
            r = requests.request(method, url, timeout=TIMEOUT, **kw)
        except requests.RequestException as e:
            last = f"connection error: {e}"
        else:
            if r.status_code == 429 or (retry_5xx and r.status_code >= 500):
                last = f"HTTP {r.status_code}"
                try:
                    wait = float(r.headers.get("Retry-After", 0))
                except ValueError:
                    wait = 0
            else:
                return r
            if attempt < MAX_ATTEMPTS:
                time.sleep(max(wait, 2 ** attempt))
                log.debug("retry %s %s (%s)", method, url, last)
                continue
            return r
        if attempt < MAX_ATTEMPTS:
            time.sleep(2 ** attempt)
            log.debug("retry %s %s (%s)", method, url, last)
    raise RuntimeError(f"{method} {url} failed after {MAX_ATTEMPTS} attempts: {last}")


def parse_json(r, who):
    """Decode a JSON body; empty body (e.g. 204) -> {}; anything else -> clear error."""
    if r.status_code == 204 or not (r.text or "").strip():
        log.warning("%s: HTTP %s with empty body for %s", who, r.status_code, r.url)
        return {}
    try:
        return r.json()
    except ValueError:
        ctype = r.headers.get("Content-Type", "?")
        snippet = r.text[:300].replace("\n", " ")
        sys.exit(f"{who} returned a non-JSON response (HTTP {r.status_code}, {ctype}) from {r.url}\n"
                 f"First 300 chars: {snippet}\n"
                 "Most likely the *_BASE URL is wrong (region / path). Check it in the console.")


# ---------------------------------------------------------------- Vision One
def v1_fetch_all(v1_filter=None):
    """Fetch every vulnerable-device item. Server-side filters are opt-in because
    this endpoint answered 500 to cveId / cveDetectionStatus filters on our tenant."""
    base, token = env("TMV1_BASE"), env("TMV1_TOKEN")
    headers = {"Authorization": f"Bearer {token}"}
    if v1_filter:
        headers["TMV1-Filter"] = v1_filter
    url = f"{base}/v3.0/asrm/vulnerableDevices"
    params = {"top": 50}
    items = []
    while url:
        r = http("GET", url, headers=headers, params=params)
        if r.status_code >= 400:
            sys.exit(f"Vision One API error {r.status_code}: {r.text[:500]}")
        data = parse_json(r, "Vision One")
        items.extend(data.get("items", []))
        url, params = data.get("nextLink"), None  # nextLink already carries the query
    return items


def item_has_cve(item, cve):
    cve = cve.upper()
    if str(item.get("cveId", "")).upper() == cve:
        return True
    return any(str(rec.get("id", "")).upper() == cve for rec in item.get("cveRecords") or [])


def v1_vulnerable_devices(cve, v1_filter=None):
    return [i for i in v1_fetch_all(v1_filter) if item_has_cve(i, cve)]


def v1_summary(item, cve=None):
    """Per-device CREM data (for one CVE, or all CVEs if cve is None)."""
    rules, c1ws, cves, status = [], set(), [], set()
    for rec in item.get("cveRecords") or []:
        rid = str(rec.get("id", ""))
        if cve and rid.upper() != cve.upper():
            continue
        if rec.get("mitigationStatus"):
            status.add(str(rec["mitigationStatus"]))
        for r in rec.get("protectionRules") or []:
            rules.append(f"{r.get('product', '?')}:{r.get('id', '?')}")
            if str(r.get("product", "")).lower() == SWP_PRODUCT and r.get("id"):
                c1ws.add(str(r["id"]))
                if rid not in cves:
                    cves.append(rid)
    return {"cves": ";".join(sorted(cves)),
            "v1_mitigation_status": ";".join(sorted(status)),
            "v1_protection_rules": ";".join(dict.fromkeys(rules)),
            "v1_ip": ";".join(item.get("ip") or []),
            "_c1ws": c1ws}


def device_name(item):
    for k in ("deviceName", "endpointName", "hostName", "name", "deviceHostName", "endpointHostName"):
        if item.get(k):
            return str(item[k])
    dev = item.get("device")
    if isinstance(dev, dict):
        for k in ("deviceName", "name", "hostName"):
            if dev.get(k):
                return str(dev[k])
    return None


# ------------------------------------------------------------------------ SWP
class SWP:
    def __init__(self):
        self.base = env("SWP_BASE")
        key = env("SWP_API_KEY")
        # SWP_AUTH=apikey (default): Cloud One key  -> "Authorization: ApiKey <key>"
        # SWP_AUTH=legacy          : legacy SWP key -> "api-secret-key: <key>"
        mode = os.environ.get("SWP_AUTH", "apikey").lower()
        if mode not in ("apikey", "legacy"):
            sys.exit("SWP_AUTH must be 'apikey' or 'legacy'")
        auth = {"Authorization": f"ApiKey {key}"} if mode == "apikey" else {"api-secret-key": key}
        self.h = {**auth, "api-version": "v1", "Content-Type": "application/json"}

    def _call(self, method, path, body=None):
        r = http(method, self.base + path, retry_5xx=False, headers=self.h,
                 data=json.dumps(body) if body is not None else None)
        if r.status_code >= 400:
            hint = (" (check SWP_AUTH: Cloud One keys use 'apikey', legacy SWP keys use 'legacy')"
                    if r.status_code in (401, 403) else "")
            raise RuntimeError(f"SWP {method} {path} -> {r.status_code}: {r.text[:300]}{hint}")
        return parse_json(r, "SWP")

    def find_computers(self, host):
        """Exact hostName match; fall back to the short name if the FQDN fails."""
        for candidate in dict.fromkeys([host, host.split(".")[0]]):
            body = {"maxItems": 10, "searchCriteria": [
                {"fieldName": "hostName", "stringTest": "equal", "stringValue": candidate}]}
            res = self._call("POST", "/computers/search", body).get("computers", [])
            if res:
                return res
        return []

    def ips_assignments(self, computer_id):
        return self._call("GET", f"/computers/{computer_id}/intrusionprevention/assignments")

    def describe_computer(self, cid):
        return self._call("GET", f"/computers/{cid}")

    def set_computer_ips_rules(self, cid, rule_ids):
        """Replace the computer's IPS rule list (callers pass existing + new). Module state untouched."""
        return self._call("POST", f"/computers/{cid}", {"intrusionPrevention": {"ruleIDs": sorted(rule_ids)}})

    def rule_by_identifier(self, ident):
        body = {"maxItems": 5, "searchCriteria": [
            {"fieldName": "identifier", "stringTest": "equal", "stringValue": str(ident)}]}
        res = self._call("POST", "/intrusionpreventionrules/search", body).get("intrusionPreventionRules", [])
        return res[0] if res else None

    def resolve_identifiers(self, idents):
        """identifier -> rule dict. Search first; if the search API errors, list all rules and match locally."""
        found, search_ok = {}, True
        for ident in idents:
            try:
                rule = self.rule_by_identifier(ident)
            except RuntimeError as e:
                log.warning("IPS rule search failed (%s); falling back to the full rule list", str(e)[:200])
                search_ok = False
                break
            if rule:
                found[ident] = rule
        if not search_ok:
            want = set(idents) - set(found)
            rules = self._call("GET", "/intrusionpreventionrules").get("intrusionPreventionRules", [])
            log.info("SWP rule list: %d rule(s) fetched", len(rules))
            for r in rules:
                if str(r.get("identifier")) in want:
                    found[str(r["identifier"])] = r
        return found

    def rules_for_cve(self, cve):
        body = {"maxItems": 1000, "searchCriteria": [
            {"fieldName": "CVE", "stringTest": "equal", "stringValue": cve}]}
        return self._call("POST", "/intrusionpreventionrules/search", body).get(
            "intrusionPreventionRules", [])


def oid(obj):
    """SWP returns the object id as "ID" (some builds "id")."""
    v = obj.get("ID", obj.get("id"))
    if v is None:
        raise RuntimeError(f"no ID field in SWP object (keys: {sorted(obj)[:12]})")
    return v


def fmt(ids, id2ident):
    """'identifier(id)' so both the console identifier and the API id are visible."""
    return ";".join(f"{id2ident.get(i, '?')}({i})" for i in sorted(ids))


def ms_to_iso(ms):
    if not ms:
        return ""
    try:
        return dt.datetime.fromtimestamp(int(ms) / 1000, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    except (ValueError, OSError, OverflowError):
        return str(ms)


def csv_safe(v):
    """Stop spreadsheet formula injection from host names etc."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s


# ----------------------------------------------------------------------- main
def confirm(n, what, yes):
    if yes:
        return
    if not sys.stdin.isatty():
        sys.exit("Refusing to write without an interactive terminal. Re-run with --yes if this is intended.")
    ans = input(f"\nType 'APPLY {n}' to {what} on {n} computer(s) (anything else cancels): ")
    if ans.strip() != f"APPLY {n}":
        sys.exit("Cancelled - nothing was changed.")


def ips_of(detail):
    ip = detail.get("intrusionPrevention") or {}
    return str(ip.get("state", "")), set(ip.get("ruleIDs") or [])


def rollback(a, swp, stamp):
    with open(a.rollback, encoding="utf-8") as f:
        before = json.load(f)["computers"]
    log.info("Rollback file: %d computer(s)", len(before))
    for cid, info in before.items():
        log.info("  %s (%s): restore %d rule id(s)", info.get("host"), cid, len(info["ruleIDs"]))
    if not a.apply:
        log.info("Dry-run only. Add --apply to restore.")
        return
    confirm(len(before), "RESTORE the previous IPS rule list", a.yes)
    for cid, info in before.items():
        try:
            swp.set_computer_ips_rules(int(cid), info["ruleIDs"])
            log.info("  restored %s (%s)", info.get("host"), cid)
        except Exception as e:
            log.error("  FAILED %s (%s): %s", info.get("host"), cid, e)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cve")
    ap.add_argument("--all-cves", action="store_true")
    ap.add_argument("--rules", choices=["all", "recommended", "optional"], default="all")
    ap.add_argument("--apply", action="store_true", help="actually assign rules (default is dry-run)")
    ap.add_argument("--yes", action="store_true", help="skip the interactive APPLY confirmation")
    ap.add_argument("--only-host", action="append", default=[], metavar="NAME")
    ap.add_argument("--rollback", metavar="FILE", help="restore the rule lists saved in a before-image file")
    ap.add_argument("--out-dir", default="reports")
    ap.add_argument("--log-dir", default="logs")
    ap.add_argument("--retention-days", type=int, default=30,
                    help="delete this tool's own logs/reports older than N days (0 = keep forever)")
    ap.add_argument("--housekeep-only", action="store_true")
    ap.add_argument("--hosts-file", help="text file, one hostname per line (skips Vision One)")
    ap.add_argument("--dump-v1", action="store_true", help="print first raw V1 item and exit")
    ap.add_argument("--v1-filter", help="optional TMV1-Filter header value (off by default)")
    ap.add_argument("-v", "--verbose", action="store_true")
    a = ap.parse_args()

    stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
    logfile = setup_logging(a.log_dir, stamp, a.verbose)

    n = housekeep(a.log_dir, LOG_PATTERN, a.retention_days) + \
        housekeep(a.out_dir, REPORT_PATTERN, a.retention_days)
    if a.retention_days > 0:
        log.info("housekeeping: %d old file(s) removed (retention %d days)", n, a.retention_days)
    if a.housekeep_only:
        return

    if a.rollback:
        return rollback(a, SWP(), stamp)

    if a.cve and a.all_cves:
        sys.exit("Use either --cve or --all-cves, not both.")
    if not a.cve and not a.all_cves:
        sys.exit("--cve CVE-xxxx-xxxx or --all-cves is required")
    cve = None
    if a.cve:
        cve = a.cve.strip().upper()
        if not CVE_PATTERN.match(cve):
            sys.exit(f"Not a valid CVE id: {a.cve}")
    label = cve or "ALL"
    if a.hosts_file and a.all_cves:
        sys.exit("--all-cves needs Vision One data; it cannot be combined with --hosts-file.")

    only = {h.lower() for h in a.only_host}

    def wanted(host):
        return not only or host.lower() in only or host.split(".")[0].lower() in only

    v1info = {}
    skipped_no_swp = []
    if a.hosts_file:
        with open(a.hosts_file, encoding="utf-8") as f:
            hosts = sorted({l.strip() for l in f if l.strip() and not l.startswith("#")})
    else:
        all_items = v1_fetch_all(a.v1_filter)
        if cve:
            items = [i for i in all_items if item_has_cve(i, cve)]
        else:
            items = [i for i in all_items if v1_summary(i)["_c1ws"]]
        if a.dump_v1:
            print(f"{len(all_items)} device item(s) in total, {len(items)} selected ({label})", file=sys.stderr)
            sample = items[0] if items else (all_items[0] if all_items else {})
            print(json.dumps(sample, indent=2, ensure_ascii=False))
            print("\nTop-level keys:", sorted(sample.keys()), file=sys.stderr)
            return
        skipped_no_swp = []
        if not cve:
            skipped_no_swp = [device_name(i) or "?" for i in all_items if not v1_summary(i)["_c1ws"]
                              and (i.get("cveRecords") or [])]
        for i in items:
            n_ = device_name(i)
            if n_:
                v1info[n_] = v1_summary(i, cve)
        hosts = sorted(v1info)
        log.info("Vision One: %d device item(s) selected for %s, %d distinct device name(s)",
                 len(items), label, len(hosts))
        if items and not hosts:
            sys.exit("Vision One returned items but no device name field was recognised; run with --dump-v1.")

    hosts = [h for h in hosts if wanted(h)]
    if not hosts:
        log.info("No matching devices for %s - nothing to do.", label)
        return

    swp = SWP()
    id2ident, ident2id = {}, {}
    all_cve_ids = set()      # used when there is no per-host CREM data (--hosts-file)
    v1_idents = set().union(*(v["_c1ws"] for v in v1info.values())) if v1info else set()

    if v1_idents:
        # Preferred: take the rule list CREM itself shows (product c1ws) and map to SWP ids.
        try:
            found = swp.resolve_identifiers(sorted(v1_idents))
        except RuntimeError as e:
            log.warning("SWP rule lookup failed: %s", e)
            found = {}
        for ident, rule in found.items():
            ident2id[ident] = oid(rule)
            id2ident[oid(rule)] = ident
        missing = v1_idents - set(ident2id)
        if missing and cve:  # fallback: search by CVE and match on identifier
            try:
                for r in swp.rules_for_cve(cve):
                    if str(r.get("identifier")) in missing:
                        ident2id[str(r["identifier"])] = oid(r)
                        id2ident[oid(r)] = str(r["identifier"])
            except RuntimeError as e:
                log.warning("SWP CVE rule search failed: %s", e)
        missing = v1_idents - set(ident2id)
        log.info("CREM lists %d SWP rule(s) for %s: %s | resolved in SWP: %d",
                 len(v1_idents), label, ", ".join(sorted(v1_idents)), len(ident2id))
        if missing:
            log.warning("Could not map to SWP rule ids: %s", ", ".join(sorted(missing)))
    elif v1info:
        log.info("CREM lists no SWP (%s) rule for %s - nothing to assign.", SWP_PRODUCT, label)
    else:
        cve_rules = swp.rules_for_cve(cve)
        if not cve_rules:
            sys.exit(f"SWP returned no IPS rules for {cve}. Check the search field name / rule updates.")
        for r in cve_rules:
            all_cve_ids.add(oid(r))
            id2ident[oid(r)] = str(r.get("identifier", "?"))
        log.info("SWP: %d IPS rule(s) map to %s: %s", len(all_cve_ids), cve,
                 ", ".join(id2ident[i] for i in sorted(all_cve_ids)))

    rows = []
    for host in hosts:
        base = {k: v for k, v in v1info.get(host, {}).items()}
        row = {"cve": label, "host": host, "swp_status": "", "swp_computer_id": "", "ips_state": "", "note": "",
               "last_reco_scan": "", "assigned": "", "recommended_to_assign": "", "optional": "",
               "to_add": "", "apply_result": "",
               "cves": base.get("cves", ""), "v1_mitigation_status": base.get("v1_mitigation_status", ""),
               "v1_protection_rules": base.get("v1_protection_rules", ""), "v1_ip": base.get("v1_ip", ""),
               "_cid": None, "_to_add": set(), "_have": set()}
        if v1info:
            cve_ids = {ident2id[i] for i in v1info[host]["_c1ws"] if i in ident2id}
            unmapped = v1info[host]["_c1ws"] - set(ident2id)
        else:
            cve_ids, unmapped = all_cve_ids, set()
        try:
            comps = swp.find_computers(host)
            if len(comps) != 1:
                row["swp_status"] = "not in SWP" if not comps else f"ambiguous ({len(comps)} matches)"
                row["note"] = ("CREM only - not managed by SWP under this hostname; use another product "
                               "(see v1_protection_rules) or check the SWP hostname") if not comps else \
                    "several SWP computers share this name - skipped, nothing will be applied"
            else:
                row["swp_status"] = "ok"
                cid = oid(comps[0])
                row["swp_computer_id"], row["_cid"] = cid, cid
                asg = swp.ips_assignments(cid)
                state, own = ips_of(swp.describe_computer(cid))
                row["ips_state"] = state
                assigned = set(asg.get("ruleIDs") or [])
                reco = set(asg.get("recommendedToAssignRuleIDs") or [])
                row["_have"] = assigned | own
                row["last_reco_scan"] = ms_to_iso(asg.get("lastRecommendationScanDate"))
                notes = []
                if not row["last_reco_scan"]:
                    notes.append("no recommendation scan on record - 'optional' is not reliable")
                if unmapped:
                    notes.append("rule(s) not found in SWP: " + ",".join(sorted(unmapped)))
                if state and state.lower() in ("off", "inactive"):
                    notes.append("IPS module is OFF - rules would not be enforced")
                row["note"] = "; ".join(notes)
                rec_new = (reco & cve_ids) - assigned
                opt_new = cve_ids - assigned - reco
                row["assigned"] = fmt(assigned & cve_ids, id2ident)
                row["recommended_to_assign"] = fmt(rec_new, id2ident)
                row["optional"] = fmt(opt_new, id2ident)
                to_add = {"all": rec_new | opt_new, "recommended": rec_new, "optional": opt_new}[a.rules]
                row["_to_add"] = to_add - row["_have"]
                row["to_add"] = fmt(row["_to_add"], id2ident)
        except Exception as e:  # keep going, record the failure
            row["swp_status"] = "error"
            row["note"] = f"error: {e}"
            log.warning("%s: %s", host, e)
        rows.append(row)
        log.info("  %s: %s%s", host, "will add " + row["to_add"] if row["to_add"] else "nothing to add",
                 f"  [{row['note']}]" if row["note"] else "")

    plan = [r for r in rows if r["_cid"] and r["_to_add"]]
    log.info("Plan: %d computer(s) need rules (--rules %s), %d rule assignment(s) in total",
             len(plan), a.rules, sum(len(r["_to_add"]) for r in plan))

    not_in = [r for r in rows if r["swp_status"] == "not in SWP"]
    amb = [r for r in rows if r["swp_status"].startswith("ambiguous")]
    err = [r for r in rows if r["swp_status"] == "error"]
    log.info("SWP match: %d ok, %d CREM-only (not in SWP), %d ambiguous, %d error",
             sum(r["swp_status"] == "ok" for r in rows), len(not_in), len(amb), len(err))
    for r in not_in:
        others = ";".join(x for x in r["v1_protection_rules"].split(";") if x and not x.startswith(SWP_PRODUCT + ":"))
        log.info("  CREM-only: %s  ip=%s  other-product rules: %s", r["host"], r["v1_ip"] or "-", others or "none")
    for r in amb + err:
        log.info("  needs attention: %s (%s) %s", r["host"], r["swp_status"], r["note"] if r["swp_status"] == "error" else "")
    if skipped_no_swp:
        log.info("%d CREM device(s) have CVEs but no SWP rule at all - not part of this run: %s",
                 len(skipped_no_swp), ", ".join(sorted(skipped_no_swp)[:20]) + (" ..." if len(skipped_no_swp) > 20 else ""))

    if a.apply and plan:
        confirm(len(plan), f"ADD IPS rules ({a.rules})", a.yes)
        # 1) before-image
        before = {}
        for r in plan:
            _, own = ips_of(swp.describe_computer(r["_cid"]))
            before[str(r["_cid"])] = {"host": r["host"], "ruleIDs": sorted(own)}
        os.makedirs(a.out_dir, exist_ok=True)
        bpath = os.path.join(a.out_dir, f"crem_ips_before_{stamp}.json")
        with open(bpath, "w", encoding="utf-8") as f:
            json.dump({"created": stamp, "swp_base": swp.base, "computers": before}, f, indent=2)
        secure(bpath)
        log.info("Before-image saved: %s (restore with --rollback)", bpath)
        # 2) apply, add-only, verify
        for r in plan:
            cid = r["_cid"]
            try:
                _, own = ips_of(swp.describe_computer(cid))
                new = own | r["_have"] | r["_to_add"]
                swp.set_computer_ips_rules(cid, new)
                _, after = ips_of(swp.describe_computer(cid))
                lost = (own | r["_to_add"]) - after
                r["apply_result"] = "ok" if not lost else "VERIFY FAILED, missing: " + fmt(lost, id2ident)
            except Exception as e:
                r["apply_result"] = f"FAILED: {e}"
            log.info("  %s: %s", r["host"], r["apply_result"])
    elif a.apply:
        log.info("Nothing to apply.")
    else:
        log.info("DRY-RUN: nothing was changed. Review the CSV, then re-run with --apply.")

    os.makedirs(a.out_dir, exist_ok=True)
    out = os.path.join(a.out_dir, f"crem_ips_report_{label}_{stamp}.csv")
    cols = [k for k in rows[0].keys() if not k.startswith("_")]
    with open(out, "w", newline="", encoding="utf-8-sig") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows({k: csv_safe(r[k]) for k in cols} for r in rows)
    secure(out)
    log.info("Wrote %d row(s) to %s (log: %s)", len(rows), out, logfile)


if __name__ == "__main__":
    main()
