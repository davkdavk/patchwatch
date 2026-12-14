#!/usr/bin/env python3
"""
PatchWatch - vulnerability & patch advisor for Linux and Windows
=================================================================

A single-file desktop app (Tkinter, Python 3.8+, standard library only) that
checks this computer against published vulnerability data and recommends patches.

Linux
  * Debian / Ubuntu / Mint (apt)  - every installed package checked against OSV.dev
                                    (Debian Security Tracker + Ubuntu CVE data)
  * Alpine (apk)                  - checked against OSV.dev (Alpine secdb)
  * RHEL / Fedora / Rocky / Alma  - security advisories + CVEs from dnf/yum updateinfo
  * openSUSE / SLES (zypper)      - security patches + CVEs from zypper
  * Arch (pacman)                 - arch-audit (Arch Security Tracker)
  * Reboot / pending-kernel checks

Windows
  * Pending updates from Windows Update (incl. their CVEs and MSRC severity)
  * Microsoft Security Response Center (MSRC) Patch Tuesday data for the last N
    months, matched to your exact Windows build to find unpatched CVEs
  * Outdated applications via winget, cross-checked with CISA KEV
  * Reboot-pending check

Everything is enriched with
  * CISA Known Exploited Vulnerabilities (KEV) catalog - "being exploited now"
  * FIRST EPSS - probability of exploitation in the next 30 days

Usage
  python3 patchwatch.py                 # GUI
  python3 patchwatch.py --cli           # text report in the terminal
  python3 patchwatch.py --html out.html # write an HTML report (also --json / --csv)

Background mode (or use the "Background checks…" button in the app)
  python3 patchwatch.py --install-schedule 6   # check every 6 hours + at start-up, notify on new issues
  python3 patchwatch.py --schedule-status
  python3 patchwatch.py --uninstall-schedule
  python3 patchwatch.py --check                # one quiet check (what the schedule runs)

PatchWatch only reads information and recommends commands; it never installs anything.
Administrator/root rights are not required (some package managers give more complete
results with fresh metadata - e.g. run `sudo apt update` first).
"""
from __future__ import annotations

import argparse
import base64
import csv
import datetime as dt
import hashlib
import html
import json
import math
import os
import platform
import queue
import re
import shlex
import shutil
import socket
import subprocess
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

try:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
except ImportError:  # headless Python without Tk
    tk = None

APP_NAME = "PatchWatch"
APP_VERSION = "1.0"
USER_AGENT = f"Mozilla/5.0 (compatible; {APP_NAME}/{APP_VERSION}; vulnerability-checker)"
IS_WINDOWS = sys.platform.startswith("win")
IS_LINUX = sys.platform.startswith("linux")

OSV_API = "https://api.osv.dev/v1"
MSRC_API = "https://api.msrc.microsoft.com/cvrf/v3.0"
EPSS_API = "https://api.first.org/data/v1/epss"
KEV_URLS = [
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
]

LogFn = Callable[[str], None]
ProgressFn = Callable[[float, Optional[str]], None]


# =============================================================================
# Utilities
# =============================================================================
def _data_dir() -> str:
    if IS_WINDOWS:
        base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    else:
        base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    path = os.path.join(base, "patchwatch")
    try:
        os.makedirs(path, exist_ok=True)
    except OSError:
        path = os.path.join(os.path.abspath("."), ".patchwatch-cache")
        os.makedirs(path, exist_ok=True)
    return path


DATA_DIR = _data_dir()
SETTINGS_FILE = os.path.join(DATA_DIR, "settings.json")
SEEN_FILE = os.path.join(DATA_DIR, "seen.json")
LOG_FILE = os.path.join(DATA_DIR, "patchwatch.log")
LATEST_REPORT = os.path.join(DATA_DIR, "latest-report.html")
LATEST_JSON = os.path.join(DATA_DIR, "latest-report.json")
LOCK_FILE = os.path.join(DATA_DIR, "check.lock")
TASK_NAME = "PatchWatch"


class DiskCache:
    """Tiny JSON file cache so repeat scans are fast and work briefly offline."""

    def __init__(self):
        self.dir = os.path.join(DATA_DIR, "cache")
        os.makedirs(self.dir, exist_ok=True)

    def _path(self, key: str) -> str:
        return os.path.join(self.dir, hashlib.sha1(key.encode()).hexdigest() + ".json")

    def get(self, key: str, max_age: float):
        p = self._path(key)
        try:
            if time.time() - os.path.getmtime(p) > max_age:
                return None
            with open(p, encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def set(self, key: str, value) -> None:
        p = self._path(key)
        tmp = f"{p}.{os.getpid()}.{threading.get_ident()}.tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(value, f)
            os.replace(tmp, p)
        except OSError:
            pass


CACHE = DiskCache()


class HttpError(RuntimeError):
    def __init__(self, msg, code=None):
        super().__init__(msg)
        self.code = code


def http_json(url: str, payload=None, timeout: float = 60, headers=None, retries: int = 2):
    hdrs = {"User-Agent": USER_AGENT, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, data=data, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return json.loads(r.read().decode("utf-8-sig"))
        except urllib.error.HTTPError as e:
            last = e
            if e.code in (400, 401, 403, 404, 410):
                raise HttpError(f"HTTP {e.code} for {url}", e.code)
        except (urllib.error.URLError, socket.timeout, TimeoutError, ValueError, OSError) as e:
            last = e
        if attempt < retries:
            time.sleep(1.5 * (attempt + 1))
    raise HttpError(f"{url}: {last}")


def run_cmd(cmd: List[str], timeout: float = 300, input_text: Optional[str] = None) -> Tuple[int, str, str]:
    kw = {}
    if IS_WINDOWS:
        kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    else:
        kw["env"] = dict(os.environ, LC_ALL="C", LANG="C")
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout, input=input_text, **kw)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", f"{cmd[0]}: not found"
    except subprocess.TimeoutExpired:
        return 124, "", f"{cmd[0]}: timed out after {timeout}s"
    except OSError as e:
        return 126, "", f"{cmd[0]}: {e}"


def run_powershell(script: str, timeout: float = 300) -> Tuple[int, str, str]:
    exe = shutil.which("powershell") or shutil.which("pwsh") or "powershell.exe"
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    return run_cmd([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
                    "-EncodedCommand", encoded], timeout=timeout)


def parse_json_loose(text: str):
    text = (text or "").strip()
    if not text:
        return None
    start = min([i for i in (text.find("{"), text.find("[")) if i >= 0], default=-1)
    if start < 0:
        return None
    try:
        return json.loads(text[start:])
    except ValueError:
        return None


def as_list(x) -> list:
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def norm_name(s: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower())


def version_key(s: str) -> List[int]:
    return [int(x) for x in re.findall(r"\d+", s or "")]


def fetch_many(ids, fn, workers: int = 12, progress=None) -> dict:
    out = {}
    ids = list(ids)
    if not ids:
        return out
    with ThreadPoolExecutor(max_workers=workers) as ex:
        futs = {ex.submit(fn, i): i for i in ids}
        for n, fut in enumerate(as_completed(futs), 1):
            try:
                out[futs[fut]] = fut.result()
            except Exception:
                out[futs[fut]] = None
            if progress and (n % 20 == 0 or n == len(ids)):
                progress(n, len(ids))
    return out


# =============================================================================
# Severity / scoring
# =============================================================================
SEVERITIES = ["Critical", "High", "Medium", "Low", "Unknown"]
SEV_RANK = {s: i for i, s in enumerate(SEVERITIES)}
PRIORITY_LABELS = {1: "P1 Urgent", 2: "P2 High", 3: "P3 Medium", 4: "P4 Low"}

_CVSS3_W = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _roundup(x: float) -> float:
    i = int(round(x * 100000))
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def cvss3_base_score(vector: str) -> Optional[float]:
    """CVSS v3.0/3.1 base score from a vector string."""
    if not vector or not vector.startswith("CVSS:3"):
        return None
    try:
        m = dict(p.split(":", 1) for p in vector.split("/")[1:])
        changed = m["S"] == "C"
        pr = {"N": 0.85, "L": 0.68 if changed else 0.62, "H": 0.5 if changed else 0.27}[m["PR"]]
        w = _CVSS3_W["CIA"]
        iss = 1 - (1 - w[m["C"]]) * (1 - w[m["I"]]) * (1 - w[m["A"]])
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15 if changed else 6.42 * iss
        expl = 8.22 * _CVSS3_W["AV"][m["AV"]] * _CVSS3_W["AC"][m["AC"]] * pr * _CVSS3_W["UI"][m["UI"]]
        if impact <= 0:
            return 0.0
        total = 1.08 * (impact + expl) if changed else impact + expl
        return _roundup(min(total, 10))
    except (KeyError, ValueError):
        return None


def normalize_severity(label) -> str:
    l = str(label or "").strip().lower()
    if l.startswith("crit"):
        return "Critical"
    if l in ("high", "important"):
        return "High"
    if l in ("medium", "moderate"):
        return "Medium"
    if l in ("low", "negligible"):
        return "Low"
    return "Unknown"


def severity_from_score(score: Optional[float]) -> str:
    if score is None:
        return "Unknown"
    if score >= 9:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    if score > 0:
        return "Low"
    return "Unknown"


# =============================================================================
# Data model
# =============================================================================
@dataclass
class Finding:
    id: str
    title: str = ""
    package: str = ""
    installed: str = ""
    fixed: str = ""
    severity: str = "Unknown"
    cvss: Optional[float] = None
    cves: List[str] = field(default_factory=list)
    kev: bool = False
    kev_note: str = ""
    epss: Optional[float] = None
    fix_available: bool = True
    update_ready: str = "?"
    source: str = ""
    remediation: str = ""
    advisories: List[str] = field(default_factory=list)
    binaries: List[str] = field(default_factory=list)
    urls: List[str] = field(default_factory=list)
    is_new: bool = False
    first_seen: str = ""
    distro_rating: str = ""      # the distribution's own rating, e.g. Debian "unimportant", Ubuntu "medium"
    severity_source: str = ""    # where the severity came from (distro vs generic CVSS)
    minor: bool = False          # the distribution rates this as unimportant/negligible

    @property
    def priority(self) -> int:
        epss = self.epss or 0.0
        if self.kev:
            return 1
        if self.minor:
            return 4
        if self.severity == "Critical" and epss >= 0.1:
            p = 1
        elif self.severity in ("Critical", "High") or epss >= 0.1:
            p = 2
        elif self.severity == "Medium":
            p = 3
        else:
            p = 4
        if not self.fix_available and epss < 0.1:
            p = max(p, 3)   # nothing to install yet: it goes on the watch list, not the to-do list
        return p

    @property
    def watch(self) -> bool:
        """No fix yet and not minor: something to keep an eye on."""
        return not self.fix_available and not self.minor

    @property
    def priority_label(self) -> str:
        if self.watch and not self.kev:
            return "Watch"
        if self.minor and not self.kev:
            return "Minor"
        return PRIORITY_LABELS[self.priority]

    def sort_key(self):
        return (self.priority, not self.fix_available, self.minor, -(self.epss or 0), -(self.cvss or 0), self.id)

    def links(self) -> List[Tuple[str, str]]:
        out = []
        for c in self.cves[:12]:
            out.append((f"{c} on NVD", f"https://nvd.nist.gov/vuln/detail/{c}"))
        if self.source.startswith("OSV.dev (Debian") and self.cves:
            out.insert(0, ("Debian security tracker", f"https://security-tracker.debian.org/tracker/{self.cves[0]}"))
        if self.source.startswith("OSV.dev (Ubuntu") and self.cves:
            out.insert(0, ("Ubuntu CVE page", f"https://ubuntu.com/security/{self.cves[0]}"))
        for a in self.advisories[:12]:
            out.append((f"{a} on OSV.dev", f"https://osv.dev/vulnerability/{urllib.parse.quote(a)}"))
        for u in self.urls:
            out.append((u, u))
        return out

    def to_dict(self) -> dict:
        d = {k: getattr(self, k) for k in self.__dataclass_fields__}
        d["priority"] = self.priority_label
        return d


@dataclass
class Action:
    priority: int
    title: str
    detail: str = ""
    commands: List[str] = field(default_factory=list)
    links: List[str] = field(default_factory=list)
    related: list = field(default_factory=list)  # findings this action fixes (priority re-evaluated later)

    def export(self) -> dict:
        return {"priority": PRIORITY_LABELS[self.priority], "title": self.title, "detail": self.detail,
                "commands": self.commands, "links": self.links}


@dataclass
class ScanOptions:
    msrc_months: int = 3
    windows_product: Optional[str] = None  # None = auto-detect
    max_cve_lookups: int = 2500
    use_epss: bool = True


@dataclass
class ScanResult:
    platform: str
    system: Dict[str, str] = field(default_factory=dict)
    findings: List[Finding] = field(default_factory=list)
    actions: List[Action] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)
    advisories: List[dict] = field(default_factory=list)
    product_terms: List[str] = field(default_factory=list)
    extra: dict = field(default_factory=dict)
    started: str = ""
    finished: str = ""

    def to_dict(self) -> dict:
        return {
            "tool": f"{APP_NAME} {APP_VERSION}",
            "platform": self.platform,
            "started": self.started,
            "finished": self.finished,
            "system": self.system,
            "notes": self.notes,
            "actions": [a.export() for a in self.actions],
            "findings": [f.to_dict() for f in self.findings],
            "exploited_advisories": self.advisories,
        }


# =============================================================================
# Threat intelligence feeds
# =============================================================================
def load_kev(log: LogFn) -> List[dict]:
    cached = CACHE.get("kev", 6 * 3600)
    if cached:
        return cached
    for url in KEV_URLS:
        try:
            data = http_json(url, timeout=90)
            vulns = data.get("vulnerabilities") or []
            if vulns:
                CACHE.set("kev", vulns)
                log(f"Loaded CISA KEV catalog ({len(vulns)} entries)")
                return vulns
        except Exception as e:
            log(f"KEV feed unavailable from {url}: {e}")
    stale = CACHE.get("kev", 10 ** 10)
    if stale:
        log("Using cached (stale) CISA KEV catalog")
    return stale or []


def load_epss(cves: List[str], log: LogFn) -> Dict[str, float]:
    out: Dict[str, float] = {}
    todo = sorted({c for c in cves if re.match(r"^CVE-\d{4}-\d+$", c)})
    chunks = [todo[i:i + 80] for i in range(0, len(todo), 80)]

    def get(chunk):
        key = "epss:" + hashlib.sha1(",".join(chunk).encode()).hexdigest()
        cached = CACHE.get(key, 24 * 3600)
        if cached is not None:
            return cached
        d = http_json(f"{EPSS_API}?cve={','.join(chunk)}&limit=100", timeout=60)
        rows = {r["cve"]: float(r.get("epss", 0)) for r in d.get("data", [])}
        CACHE.set(key, rows)
        return rows

    res = fetch_many(range(len(chunks)), lambda i: get(chunks[i]), workers=4)
    failed = 0
    for v in res.values():
        if v is None:
            failed += 1
        else:
            out.update(v)
    if failed:
        log(f"EPSS lookups failed for {failed} batch(es)")
    return out


def osv_querybatch(queries: List[dict], log: LogFn, progress=None) -> List[set]:
    results = [set() for _ in queries]
    step = 500
    for start in range(0, len(queries), step):
        chunk = queries[start:start + step]
        resp = http_json(f"{OSV_API}/querybatch", {"queries": chunk}, timeout=180)
        for j, r in enumerate(resp.get("results", []) or []):
            for v in r.get("vulns") or []:
                results[start + j].add(v["id"])
            token = r.get("next_page_token")
            while token:
                q = dict(chunk[j])
                q["page_token"] = token
                rr = http_json(f"{OSV_API}/query", q, timeout=180)
                for v in rr.get("vulns") or []:
                    results[start + j].add(v["id"])
                token = rr.get("next_page_token")
        if progress:
            progress(min(start + step, len(queries)), len(queries))
    return results


def osv_get_vuln(vid: str) -> Optional[dict]:
    key = f"osv:{vid}"
    cached = CACHE.get(key, 3 * 86400)
    if cached is not None:
        return None if cached.get("_missing") else cached
    try:
        v = http_json(f"{OSV_API}/vulns/{urllib.parse.quote(vid)}", timeout=60)
    except HttpError as e:
        if e.code == 404:
            CACHE.set(key, {"_missing": True})
            return None
        raise
    CACHE.set(key, v)
    return v


def osv_cves(v: dict) -> List[str]:
    out: List[str] = []
    for a in [v.get("id", "")] + list(v.get("aliases") or []) + list(v.get("upstream") or []):
        m = re.search(r"CVE-\d{4}-\d{4,}", a or "")
        if m and m.group(0) not in out:
            out.append(m.group(0))
    return out


MINOR_RATINGS = {"unimportant", "negligible"}


def osv_distro_rating(v: dict, name: str, eco: str) -> str:
    """The distribution's own rating for this package: Debian 'urgency' or Ubuntu 'priority'."""
    for s in v.get("severity") or []:
        if s.get("type") == "Ubuntu" and s.get("score"):
            return str(s["score"]).strip().lower()
    for aff in _osv_entries(v, name, eco):
        es = aff.get("ecosystem_specific") or {}
        r = es.get("urgency") or es.get("priority") or es.get("severity")
        if r:
            return str(r).strip().lower().rstrip("*")
    return ""


def osv_severity(v: dict) -> Tuple[str, Optional[float]]:
    """Generic severity (CVSS where available)."""
    label = "Unknown"
    for s in v.get("severity") or []:
        t, sc = s.get("type", ""), s.get("score", "")
        if t.startswith("CVSS_V3"):
            score = cvss3_base_score(sc)
            if score is not None:
                return severity_from_score(score), score
        elif t == "Ubuntu":
            label = normalize_severity(sc)
    if label == "Unknown":
        label = normalize_severity((v.get("database_specific") or {}).get("severity"))
    if label == "Unknown":
        for aff in v.get("affected") or []:
            es = aff.get("ecosystem_specific") or {}
            label = normalize_severity(es.get("severity") or es.get("urgency"))
            if label != "Unknown":
                break
    return label, None


def apply_distro_rating(f: Finding, distro: str) -> None:
    r = f.distro_rating
    if not r:
        return
    if r in MINOR_RATINGS:
        f.minor = True
        f.severity = "Low"
        f.severity_source = f"{distro} rates it {r}"
    elif r == "end-of-life":
        f.severity_source = f"{distro} no longer provides security support for this package"
    elif normalize_severity(r) != "Unknown":
        f.severity = normalize_severity(r)
        f.severity_source = f"{distro} rating: {r}"


def _osv_entries(v: dict, name: str, eco: str) -> list:
    """Affected entries for this package in *this* release. Only if the record has no entry for this
    release at all do we fall back to other releases of the same distribution (e.g. Debian:13 -> Debian)."""
    same_pkg = [a for a in v.get("affected") or [] if (a.get("package") or {}).get("name") == name]
    exact = [a for a in same_pkg if (a.get("package") or {}).get("ecosystem", "") == eco]
    if exact:
        return exact
    base = eco.split(":")[0]
    return [a for a in same_pkg if (a.get("package") or {}).get("ecosystem", "") in (base, "")]


def osv_fixed_version(v: dict, name: str, eco: str) -> str:
    """The fixed version for this release, or "" if this release has no fix yet.
    Never borrows a fix from another release (e.g. Debian testing) - that fix isn't installable here."""
    found = []
    for aff in _osv_entries(v, name, eco):
        for rng in aff.get("ranges") or []:
            for ev in rng.get("events") or []:
                if "fixed" in ev:
                    found.append(ev["fixed"])
    return found[-1] if found else ""


def osv_summary(v: dict) -> str:
    s = (v.get("summary") or "").strip()
    if not s:
        details = (v.get("details") or "").strip()
        s = details.split("\n\n")[0].replace("\n", " ")
    return s[:400]


# =============================================================================
# Linux scanner
# =============================================================================
UBUNTU_CODENAMES = {
    "bionic": ("18.04", True), "focal": ("20.04", True), "jammy": ("22.04", True),
    "noble": ("24.04", True), "oracular": ("24.10", False), "plucky": ("25.04", False),
    "questing": ("25.10", False), "resolute": ("26.04", True),
}
DEBIAN_CODENAMES = {"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14"}


def read_os_release() -> Dict[str, str]:
    d: Dict[str, str] = {}
    for p in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            with open(p, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if "=" in line and not line.startswith("#"):
                        k, v = line.split("=", 1)
                        d[k] = v.strip().strip('"').strip("'")
            break
        except OSError:
            continue
    return d


class LinuxScanner:
    def __init__(self, opts: ScanOptions, log: LogFn, progress: ProgressFn):
        self.opts, self.log, self.progress = opts, log, progress
        self.osr = read_os_release()

    # ---- detection ---------------------------------------------------------
    def family(self) -> str:
        ids = {self.osr.get("ID", "").lower()} | set(self.osr.get("ID_LIKE", "").lower().split())
        if ids & {"debian", "ubuntu"} and shutil.which("dpkg-query"):
            return "apt"
        if "alpine" in ids and shutil.which("apk"):
            return "apk"
        if ids & {"rhel", "fedora", "centos", "rocky", "almalinux", "ol", "amzn"}:
            return "dnf"
        if ids & {"suse", "opensuse", "sles", "opensuse-leap", "opensuse-tumbleweed"} or shutil.which("zypper"):
            return "zypper"
        if ids & {"arch", "manjaro", "endeavouros"} or shutil.which("pacman"):
            return "pacman"
        for tool, fam in (("dpkg-query", "apt"), ("apk", "apk"), ("dnf", "dnf"), ("yum", "dnf")):
            if shutil.which(tool):
                return fam
        return "unknown"

    def osv_ecosystem(self) -> Optional[str]:
        osr = self.osr
        osid = osr.get("ID", "").lower()
        like = osr.get("ID_LIKE", "").lower().split()
        vid = osr.get("VERSION_ID", "")
        if osid == "ubuntu" and vid:
            lts = "LTS" in osr.get("VERSION", "") or UBUNTU_CODENAMES.get(osr.get("VERSION_CODENAME", ""), ("", False))[1]
            return f"Ubuntu:{vid}:LTS" if lts else f"Ubuntu:{vid}"
        if osid == "debian" and vid:
            return f"Debian:{vid.split('.')[0]}"
        if osid == "alpine" and vid:
            mm = ".".join(vid.split(".")[:2])
            return f"Alpine:v{mm}"
        # derivatives (Mint, Pop!_OS, Zorin, elementary, LMDE, Kali-like ...)
        ucode = osr.get("UBUNTU_CODENAME", "")
        if ucode in UBUNTU_CODENAMES:
            v, lts = UBUNTU_CODENAMES[ucode]
            return f"Ubuntu:{v}:LTS" if lts else f"Ubuntu:{v}"
        dcode = osr.get("DEBIAN_CODENAME", "") or (osr.get("VERSION_CODENAME", "") if "debian" in like else "")
        if dcode in DEBIAN_CODENAMES:
            return f"Debian:{DEBIAN_CODENAMES[dcode]}"
        return None

    # ---- main --------------------------------------------------------------
    def scan(self) -> ScanResult:
        res = ScanResult(platform="Linux")
        fam = self.family()
        res.system.update({
            "Hostname": socket.gethostname(),
            "Operating system": self.osr.get("PRETTY_NAME", platform.platform()),
            "Kernel": platform.release(),
            "Architecture": platform.machine(),
            "Package manager": fam,
        })
        self.progress(3, "Reading installed packages")
        handler = {
            "apt": self.scan_apt, "apk": self.scan_apk, "dnf": self.scan_dnf,
            "zypper": self.scan_zypper, "pacman": self.scan_pacman,
        }.get(fam)
        if handler:
            handler(res)
        else:
            res.notes.append("Could not identify a supported package manager "
                             "(apt, apk, dnf/yum, zypper, pacman).")
        self.kernel_checks(res)
        return res

    # ---- OSV-backed scanning (apt/apk) --------------------------------------
    def osv_scan(self, eco: str, pkgmap: Dict[Tuple[str, str], List[Tuple[str, str]]]) -> List[Finding]:
        keys = list(pkgmap.keys())
        queries = [{"package": {"name": n, "ecosystem": eco}, "version": v} for n, v in keys]
        self.progress(8, f"Checking {len(queries)} source packages against OSV.dev ({eco})")
        ids_per = osv_querybatch(
            queries, self.log,
            progress=lambda n, t: self.progress(8 + 17 * n / t, f"OSV.dev package check {n}/{t}"))
        all_ids = set().union(*ids_per) if ids_per else set()
        self.log(f"OSV.dev reports {len(all_ids)} advisory records affecting installed packages")
        recs = fetch_many(
            sorted(all_ids), osv_get_vuln, workers=16,
            progress=lambda n, t: self.progress(25 + 40 * n / t, f"Downloading advisory details {n}/{t}"))
        findings: List[Finding] = []
        for (name, ver), ids in zip(keys, ids_per):
            bins = sorted({b for b, _ in pkgmap[(name, ver)]})
            per: Dict[str, Finding] = {}
            for vid in sorted(ids):
                v = recs.get(vid)
                if not v:
                    continue
                cves = osv_cves(v) or [vid]
                fixed = osv_fixed_version(v, name, eco)
                sev, score = osv_severity(v)
                rating = osv_distro_rating(v, name, eco)
                summary = osv_summary(v)
                for c in cves:
                    f = per.get(c)
                    if f is None:
                        f = Finding(id=c, package=name, installed=ver, source=f"OSV.dev ({eco})",
                                    binaries=bins, fix_available=False,
                                    cves=[c] if c.startswith("CVE-") else [])
                        per[c] = f
                    if vid != c and vid not in f.advisories:
                        f.advisories.append(vid)
                    if fixed:
                        if not f.fixed or version_key(fixed) > version_key(f.fixed):
                            f.fixed = fixed
                        f.fix_available = True
                    if score is not None and (f.cvss is None or score > f.cvss):
                        f.cvss = score
                    if rating and rating not in ("not yet assigned", "untriaged", "unknown"):
                        if not f.distro_rating or rating in MINOR_RATINGS or c in vid:
                            f.distro_rating = rating
                    if sev != "Unknown" and SEV_RANK[sev] < SEV_RANK[f.severity]:
                        f.severity = sev
                        f.severity_source = "generic CVSS score"
                    if summary and (c in vid or not f.title):
                        f.title = summary
            for f in per.values():
                apply_distro_rating(f, "Ubuntu" if eco.startswith("Ubuntu") else eco.split(":")[0])
            findings.extend(per.values())
        return findings

    # ---- apt ---------------------------------------------------------------
    def dpkg_packages(self) -> Dict[Tuple[str, str], List[Tuple[str, str]]]:
        fmt = "${db:Status-Abbrev}\t${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n"
        rc, out, err = run_cmd(["dpkg-query", "-W", "-f=" + fmt])
        old_format = rc != 0 or "source:" in out
        if old_format:
            rc, out, err = run_cmd(["dpkg-query", "-W", "-f=${Status}\t${Package}\t${Version}\t${Source}\n"])
        pkgs: Dict[Tuple[str, str], List[Tuple[str, str]]] = {}
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            status = parts[0]
            if old_format:
                if "installed" not in status or "not-installed" in status:
                    continue
                binname, ver, srcfield = parts[1].split(":")[0], parts[2], parts[3]
                m = re.match(r"^(\S+)(?:\s+\(([^)]+)\))?", srcfield)
                src = (m.group(1) if m and srcfield else "") or binname
                srcver = (m.group(2) if m and m.group(2) else "") or ver
            else:
                if not status.startswith("ii"):
                    continue
                binname, ver = parts[1].split(":")[0], parts[2]
                src = parts[3] or binname
                srcver = (parts[4] if len(parts) > 4 else "") or ver
            pkgs.setdefault((src, srcver), []).append((binname, ver))
        return pkgs

    def apt_upgradable(self) -> Dict[str, str]:
        rc, out, _ = run_cmd(["apt", "list", "--upgradable"], timeout=180)
        upg = {}
        for line in out.splitlines():
            m = re.match(r"^([^/\s]+)/(\S+)\s+(\S+)", line)
            if m and "upgradable" in line:
                upg[m.group(1)] = m.group(3)
        return upg

    def scan_apt(self, res: ScanResult) -> None:
        pkgs = self.dpkg_packages()
        nbin = sum(len(v) for v in pkgs.values())
        res.system["Installed packages"] = f"{nbin} ({len(pkgs)} source packages)"
        names = {s for s, _ in pkgs} | {b for v in pkgs.values() for b, _ in v}
        res.product_terms = sorted(names)
        upg = self.apt_upgradable()
        res.system["Updates available (apt)"] = str(len(upg))
        self.log(f"{nbin} installed packages, {len(upg)} upgradable")
        self._apt_metadata_age(res)

        eco = self.osv_ecosystem()
        res.system["OSV ecosystem"] = eco or "not supported"
        findings: List[Finding] = []
        if eco:
            try:
                findings = self.osv_scan(eco, pkgs)
            except Exception as e:
                res.notes.append(f"OSV.dev lookup failed ({e}). Showing pending updates only.")
                self.log(f"OSV.dev lookup failed: {e}")
        else:
            res.notes.append("This release is not covered by OSV.dev (e.g. Debian testing/sid). "
                             "Only pending updates are shown.")
        for f in findings:
            ready = [b for b in f.binaries if b in upg]
            if ready:
                f.update_ready = "Yes"
                f.remediation = "sudo apt install --only-upgrade " + " ".join(ready)
            elif f.fix_available:
                f.update_ready = "No"
                f.remediation = ("Fix published (" + f.fixed + ") but not offered by apt here yet - run "
                                 "'sudo apt update'; check that the security repository is enabled"
                                 + (" or that Ubuntu Pro/ESM is attached" if "Ubuntu" in eco else "") + ".")
            else:
                f.update_ready = "-"
                f.remediation = "No fixed version published by the distribution yet. Monitor, or mitigate."
        res.findings.extend(findings)
        res.extra["updates_available"] = len(upg)
        eol = sorted({f.package for f in findings if f.distro_rating == "end-of-life"})
        if eol:
            res.actions.append(Action(3, f"{len(eol)} installed package{'s' if len(eol) != 1 else ''} no longer "
                                         f"get{'s' if len(eol) == 1 else ''} security updates from Debian",
                                      "Debian's security team has stopped supporting these. If you don't use them, "
                                      "removing them removes their vulnerabilities: " + ", ".join(eol[:25]),
                                      [f"apt-cache rdepends --installed {eol[0]}   # check what needs it first"]))

        # pending upgrades that OSV didn't flag (still worth installing)
        flagged = {b for f in findings for b in f.binaries}
        others = sorted(set(upg) - flagged)

        fixable_ready = sorted({b for f in findings if f.update_ready == "Yes" for b in f.binaries if b in upg})
        res.extra["updates_fixing"] = len(fixable_ready)
        if fixable_ready:
            top = min(f.priority for f in findings if f.update_ready == "Yes")
            n = sum(1 for f in findings if f.update_ready == "Yes")
            cmds = ["sudo apt update"]
            if len(fixable_ready) <= 40:
                cmds.append("sudo apt install --only-upgrade " + " ".join(fixable_ready))
            else:
                cmds.append("sudo apt upgrade")
            res.actions.append(Action(top, f"Install security fixes for {len(fixable_ready)} packages ({n} vulnerabilities)",
                                      "These updates are already available from your configured repositories.",
                                      cmds, related=[f for f in findings if f.update_ready == "Yes"]))
            if "Ubuntu" in (eco or "") and shutil.which("pro"):
                urgent = [f.id for f in findings if f.priority == 1 and f.id.startswith("CVE-")][:10]
                if urgent:
                    res.actions.append(Action(1, "Fix actively exploited CVEs with the Ubuntu 'pro fix' tool",
                                              "Ubuntu's tool resolves the exact packages for each CVE.",
                                              [f"sudo pro fix {c}" for c in urgent]))
        not_ready = [f for f in findings if f.update_ready == "No" and not f.minor]
        if not_ready:
            res.actions.append(Action(min(f.priority for f in not_ready),
                                      f"{len(not_ready)} fixes are published but not yet offered to this machine",
                                      "Refresh package lists. If they still don't appear, check that the security "
                                      "repository is enabled (Debian: '<codename>-security'; Ubuntu: '<codename>-security')"
                                      + ("; some Ubuntu fixes are only in ESM - attach the free Ubuntu Pro subscription."
                                         if "Ubuntu" in (eco or "") else "."),
                                      ["sudo apt update", "apt list --upgradable"]
                                      + (["sudo pro attach   # free for personal use", "pro security-status"]
                                         if "Ubuntu" in (eco or "") else []), related=not_ready))
        if others:
            res.actions.append(Action(4, f"Install {len(others)} other pending updates",
                                      "Not linked to a known CVE, but often contain bug or hardening fixes.",
                                      ["sudo apt update", "sudo apt upgrade"]))
        if "unattended-upgrades" not in names:
            res.actions.append(Action(4, "Turn on automatic security updates",
                                      "unattended-upgrades installs security fixes daily without you having to remember.",
                                      ["sudo apt install unattended-upgrades",
                                       "sudo dpkg-reconfigure -plow unattended-upgrades"]))

    def _apt_metadata_age(self, res: ScanResult) -> None:
        try:
            lists = "/var/lib/apt/lists"
            newest = max(os.path.getmtime(os.path.join(lists, f)) for f in os.listdir(lists)
                         if f.endswith(("Packages", "InRelease", "Release")))
            age_h = (time.time() - newest) / 3600
            res.system["Package lists refreshed"] = f"{age_h:.0f} hours ago"
            if age_h > 48:
                res.actions.append(Action(2, "Refresh package lists (they are more than 2 days old)",
                                          "Without fresh lists, apt doesn't know about the newest security updates.",
                                          ["sudo apt update"]))
        except (OSError, ValueError):
            pass

    # ---- apk ---------------------------------------------------------------
    def scan_apk(self, res: ScanResult) -> None:
        rc, out, _ = run_cmd(["apk", "list", "-I"])
        pkgs: Dict[Tuple[str, str], List[Tuple[str, str]]] = {}
        for line in out.splitlines():
            m = re.match(r"^(\S+)\s+\S+\s+\{([^}]*)\}", line)
            if not m:
                continue
            mm = re.match(r"^(.+)-([^-]+-r\d+)$", m.group(1))
            if not mm:
                continue
            binname, ver, origin = mm.group(1), mm.group(2), m.group(2) or mm.group(1)
            pkgs.setdefault((origin, ver), []).append((binname, ver))
        res.system["Installed packages"] = str(sum(len(v) for v in pkgs.values()))
        res.product_terms = sorted({s for s, _ in pkgs} | {b for v in pkgs.values() for b, _ in v})
        rc, out, _ = run_cmd(["apk", "list", "-u"])
        upg = set()
        for line in out.splitlines():
            m = re.match(r"^(\S+)\s", line)
            mm = re.match(r"^(.+)-([^-]+-r\d+)$", m.group(1)) if m else None
            if mm:
                upg.add(mm.group(1))
        eco = self.osv_ecosystem()
        res.system["OSV ecosystem"] = eco or "not supported"
        findings: List[Finding] = []
        if eco:
            try:
                findings = self.osv_scan(eco, pkgs)
            except Exception as e:
                res.notes.append(f"OSV.dev lookup failed ({e}).")
        for f in findings:
            ready = [b for b in f.binaries if b in upg]
            f.update_ready = "Yes" if ready else ("No" if f.fix_available else "-")
            f.remediation = ("sudo apk upgrade " + " ".join(ready)) if ready else (
                "Run 'sudo apk update' - if still not offered, upgrade to a newer Alpine release."
                if f.fix_available else "No fix published yet.")
        res.findings.extend(findings)
        res.extra["updates_available"] = len(upg)
        ready = sorted({b for f in findings if f.update_ready == "Yes" for b in f.binaries if b in upg})
        if ready:
            res.actions.append(Action(min(f.priority for f in findings if f.update_ready == "Yes"),
                                      f"Install security fixes for {len(ready)} packages", "",
                                      ["sudo apk update", "sudo apk upgrade " + " ".join(ready[:60])],
                                      related=[f for f in findings if f.update_ready == "Yes"]))
        elif upg:
            res.actions.append(Action(4, f"Install {len(upg)} pending updates", "",
                                      ["sudo apk update", "sudo apk upgrade"]))

    # ---- dnf / yum ---------------------------------------------------------
    NEVRA_RE = re.compile(r"^(?P<n>.+)-(?:(?P<e>\d+):)?(?P<v>[^-:]+)-(?P<r>[^-]+)\.(?P<a>[^.]+)$")

    def _parse_updateinfo(self, out: str) -> List[Tuple[str, str, str]]:
        """Returns (identifier, severity, nevra) rows from dnf4/dnf5/yum output."""
        rows = []
        sev_words = {"critical", "important", "moderate", "low", "none", "unknown"}
        for line in out.splitlines():
            toks = line.split()
            if len(toks) < 3 or toks[0].lower() in ("name", "last"):
                continue
            ident = toks[0]
            sev = "Unknown"
            for t in toks[1:]:
                if "/sec" in t.lower():
                    sev = t.split("/")[0]
                    break
                if t.lower() in sev_words:
                    sev = t
                    break
            pkg = next((t for t in reversed(toks[1:]) if self.NEVRA_RE.match(t) and "/" not in t), None)
            if pkg:
                rows.append((ident, sev, pkg))
        return rows

    def scan_dnf(self, res: ScanResult) -> None:
        tool = "dnf" if shutil.which("dnf") else ("yum" if shutil.which("yum") else None)
        if not tool:
            res.notes.append("Neither dnf nor yum was found.")
            return
        rc, out, _ = run_cmd(["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"])
        installed = {}
        for line in out.splitlines():
            if "\t" in line:
                n, v = line.split("\t", 1)
                installed[n] = v
        res.system["Installed packages"] = str(len(installed))
        res.product_terms = sorted(installed)

        self.progress(15, f"Reading security advisories with {tool} (may refresh metadata)")
        rc, cve_out, err = run_cmd([tool, "-q", "updateinfo", "list", "--security", "--with-cve"], timeout=1200)
        if rc != 0 and "with-cve" in err:
            rc, cve_out, err = run_cmd([tool, "-q", "updateinfo", "list", "cves", "--security"], timeout=1200)
        rc2, adv_out, _ = run_cmd([tool, "-q", "updateinfo", "list", "--security"], timeout=1200)
        if rc != 0 and not cve_out.strip():
            res.notes.append(f"'{tool} updateinfo' failed: {err.strip()[:300]}")
        adv_by_pkg: Dict[str, List[str]] = {}
        adv_sev: Dict[str, str] = {}
        for ident, sev, nevra in self._parse_updateinfo(adv_out):
            adv_by_pkg.setdefault(nevra, []).append(ident)
            adv_sev[ident] = sev
        per: Dict[Tuple[str, str], Finding] = {}
        for ident, sev, nevra in self._parse_updateinfo(cve_out):
            m = self.NEVRA_RE.match(nevra)
            name = m.group("n")
            key = (name, ident)
            f = per.get(key)
            if not f:
                f = Finding(id=ident, package=name, installed=installed.get(name, "?"),
                            fixed=f"{m.group('v')}-{m.group('r')}", severity=normalize_severity(sev),
                            cves=[ident] if ident.startswith("CVE-") else [], update_ready="Yes",
                            source=f"{tool} updateinfo", binaries=[name])
                per[key] = f
            for a in adv_by_pkg.get(nevra, []):
                if a not in f.advisories:
                    f.advisories.append(a)
        # advisories without CVE ids
        if not per:
            for nevra, advs in adv_by_pkg.items():
                m = self.NEVRA_RE.match(nevra)
                for a in advs:
                    per[(m.group("n"), a)] = Finding(
                        id=a, package=m.group("n"), installed=installed.get(m.group("n"), "?"),
                        fixed=f"{m.group('v')}-{m.group('r')}", severity=normalize_severity(adv_sev.get(a)),
                        update_ready="Yes", source=f"{tool} updateinfo", advisories=[a], binaries=[m.group("n")])
        for f in per.values():
            f.title = f"Security update for {f.package}" + (f" ({', '.join(f.advisories[:3])})" if f.advisories else "")
            f.remediation = (f"sudo {tool} upgrade --advisory={f.advisories[0]}" if f.advisories
                             else f"sudo {tool} upgrade {f.package}")
            f.urls = [_errata_url(a) for a in f.advisories[:3] if _errata_url(a)]
        res.findings.extend(per.values())
        res.extra["updates_available"] = len(adv_sev) or len({f.package for f in per.values()})
        if per:
            top = min(f.priority for f in per.values())
            urgent_adv = sorted({a for f in per.values() if f.priority <= 2 for a in f.advisories})
            cmds = [f"sudo {tool} upgrade --security"]
            if urgent_adv and len(urgent_adv) <= 15:
                cmds.insert(0, f"sudo {tool} upgrade " + " ".join(f"--advisory={a}" for a in urgent_adv)
                            + "   # just the high-priority ones")
            res.actions.append(Action(top, f"Apply {len(adv_sev) or len(per)} security advisories", "", cmds,
                                      related=list(per.values())))
        if "dnf-automatic" not in installed and tool == "dnf":
            res.actions.append(Action(4, "Turn on automatic security updates",
                                      "Install dnf-automatic and set upgrade_type = security and apply_updates = yes "
                                      "in /etc/dnf/automatic.conf.",
                                      ["sudo dnf install dnf-automatic",
                                       "sudo systemctl enable --now dnf-automatic.timer"]))

    # ---- zypper ------------------------------------------------------------
    def scan_zypper(self, res: ScanResult) -> None:
        self.progress(15, "Reading security patches from zypper")
        rc, out, err = run_cmd(["zypper", "--non-interactive", "--xmlout", "list-patches",
                                "--category", "security"], timeout=1200)
        rc2, rpm_out, _ = run_cmd(["rpm", "-qa", "--qf", "%{NAME}\n"])
        res.product_terms = sorted(set(rpm_out.split()))
        res.system["Installed packages"] = str(len(res.product_terms))
        start = out.find("<?xml")
        try:
            root = ET.fromstring(out[start:] if start >= 0 else out)
        except ET.ParseError:
            res.notes.append(f"Could not read zypper output: {err.strip()[:300]}")
            return
        for upd in root.iter("update"):
            if upd.get("kind") not in (None, "patch"):
                continue
            status = (upd.get("status") or "needed").lower()
            if status not in ("needed", ""):
                continue
            cves = []
            for iss in upd.iter("issue"):
                if (iss.get("type") or "").lower() == "cve":
                    cid = iss.get("id") or ""
                    cves.append(cid if cid.startswith("CVE-") else f"CVE-{cid}")
            name = upd.get("name", "?")
            res.findings.append(Finding(
                id=name, title=(upd.findtext("summary") or "").strip(), package=name,
                severity=normalize_severity(upd.get("severity")), cves=cves, update_ready="Yes",
                source="zypper", remediation=f"sudo zypper patch --category security   # includes {name}",
                advisories=[], fixed=upd.get("edition", "")))
        res.extra["updates_available"] = len(res.findings)
        if res.findings:
            res.actions.append(Action(min(f.priority for f in res.findings),
                                      f"Install {len(res.findings)} security patches", "",
                                      ["sudo zypper refresh", "sudo zypper patch --category security"],
                                      related=list(res.findings)))

    # ---- pacman ------------------------------------------------------------
    def scan_pacman(self, res: ScanResult) -> None:
        rc, out, _ = run_cmd(["pacman", "-Q"])
        installed = dict(line.split(None, 1) for line in out.splitlines() if " " in line)
        res.system["Installed packages"] = str(len(installed))
        res.product_terms = sorted(installed)
        if not shutil.which("arch-audit"):
            res.notes.append("arch-audit is not installed, so CVE data is unavailable on Arch.")
            res.actions.append(Action(2, "Install arch-audit to check packages against the Arch Security Tracker",
                                      "", ["sudo pacman -S arch-audit"]))
        else:
            self.progress(20, "Running arch-audit")
            rc, out, err = run_cmd(["arch-audit", "--format", "%n|%v|%s|%t|%c"], timeout=300)
            for line in out.splitlines():
                parts = line.split("|")
                if len(parts) < 5:
                    continue
                name, fixed, sev, typ, cves = parts[:5]
                cl = re.findall(r"CVE-\d{4}-\d+", cves)
                res.findings.append(Finding(
                    id=cl[0] if len(cl) == 1 else f"AVG:{name}", title=typ.strip() or "Vulnerability",
                    package=name, installed=installed.get(name, "?"), fixed=fixed.strip(),
                    fix_available=bool(fixed.strip()), severity=normalize_severity(sev), cves=cl,
                    update_ready="Yes" if fixed.strip() else "-", source="arch-audit",
                    remediation="sudo pacman -Syu" if fixed.strip() else "No fix released yet.",
                    urls=[f"https://security.archlinux.org/package/{name}"]))
        res.extra["updates_available"] = len({f.package for f in res.findings if f.fix_available})
        if res.findings:
            res.actions.append(Action(min(f.priority for f in res.findings),
                                      "Update the system (Arch only supports full upgrades)", "",
                                      ["sudo pacman -Syu"], related=list(res.findings)))

    # ---- kernel / reboot ---------------------------------------------------
    def kernel_checks(self, res: ScanResult) -> None:
        running = platform.release()
        reasons = []
        if os.path.exists("/var/run/reboot-required"):
            pk = ""
            try:
                with open("/var/run/reboot-required.pkgs", encoding="utf-8") as f:
                    pk = ", ".join(sorted(set(f.read().split())))
            except OSError:
                pass
            reasons.append("the system flagged a required reboot" + (f" (for: {pk})" if pk else ""))
        try:
            mods = [d for d in os.listdir("/lib/modules") if os.path.isdir(os.path.join("/lib/modules", d))]
            newest = max(mods, key=version_key) if mods else running
            if version_key(newest) > version_key(running):
                reasons.append(f"a newer kernel ({newest}) is installed but {running} is running")
        except OSError:
            pass
        if shutil.which("needs-restarting"):
            rc, _, _ = run_cmd(["needs-restarting", "-r"], timeout=120)
            if rc == 1:
                reasons.append("needs-restarting reports core libraries/kernel were updated")
        res.system["Reboot needed"] = "Yes" if reasons else "No"
        if reasons:
            res.actions.append(Action(2, "Reboot to activate installed security updates",
                                      "Patched code isn't used until restart: " + "; ".join(reasons) + ".",
                                      ["sudo reboot"]))


def _errata_url(adv: str) -> str:
    if re.match(r"^RH[SBE]A-", adv):
        return f"https://access.redhat.com/errata/{adv}"
    if adv.startswith("FEDORA-"):
        return f"https://bodhi.fedoraproject.org/updates/{adv}"
    if adv.startswith("ALSA-"):
        return f"https://errata.almalinux.org/{adv.split('-')[1].split(':')[0][:1]}/{adv.replace(':', '-')}.html"
    if adv.startswith("RLSA-"):
        return f"https://errata.rockylinux.org/{adv}"
    if adv.startswith("ELSA-"):
        return f"https://linux.oracle.com/errata/{adv}.html"
    return ""


# =============================================================================
# Windows scanner
# =============================================================================
PS_SYSINFO = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$ErrorActionPreference = 'SilentlyContinue'
$cv = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
$arch = $env:PROCESSOR_ARCHITEW6432; if (-not $arch) { $arch = $env:PROCESSOR_ARCHITECTURE }
$hf = @(Get-HotFix | ForEach-Object {
  $on = ''; try { if ($_.InstalledOn) { $on = $_.InstalledOn.ToString('yyyy-MM-dd') } } catch {}
  [pscustomobject]@{ Id = [string]$_.HotFixID; Desc = [string]$_.Description; On = $on } })
$paths = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
         'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
         'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
$apps = @(Get-ItemProperty $paths | Where-Object { $_.DisplayName -and -not $_.SystemComponent } | ForEach-Object {
  [pscustomobject]@{ Name = [string]$_.DisplayName; Version = [string]$_.DisplayVersion; Publisher = [string]$_.Publisher } })
$rb = (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') -or
      (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
[pscustomobject]@{
  ProductName = [string]$cv.ProductName; EditionID = [string]$cv.EditionID
  DisplayVersion = [string]$cv.DisplayVersion; ReleaseId = [string]$cv.ReleaseId
  CurrentBuild = [string]$cv.CurrentBuild; UBR = [string]$cv.UBR
  InstallationType = [string]$cv.InstallationType; Arch = [string]$arch
  Computer = [string]$env:COMPUTERNAME; HotFixes = $hf; Apps = $apps; RebootPending = [bool]$rb
} | ConvertTo-Json -Depth 4 -Compress
"""

PS_WU = r"""
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
try {
  $s = New-Object -ComObject Microsoft.Update.Session
  $q = $s.CreateUpdateSearcher()
  $r = $q.Search("IsInstalled=0 and IsHidden=0")
  $list = @(foreach ($u in $r.Updates) {
    [pscustomobject]@{
      Title = [string]$u.Title; KB = @($u.KBArticleIDs | ForEach-Object { [string]$_ })
      Severity = [string]$u.MsrcSeverity; CVEs = @($u.CveIDs | ForEach-Object { [string]$_ })
      Categories = @($u.Categories | ForEach-Object { [string]$_.Name })
      Url = [string]$u.SupportUrl; Reboot = [bool]$u.RebootRequired } })
  [pscustomobject]@{ Ok = $true; Updates = $list } | ConvertTo-Json -Depth 4 -Compress
} catch {
  [pscustomobject]@{ Ok = $false; Error = [string]$_.Exception.Message } | ConvertTo-Json -Compress
}
"""

KEV_PRODUCT_ALIASES = {"chromium": "chrome", "chromiumv8": "chrome", "chromiummojo": "chrome",
                       "acrobatandreader": "acrobat", "acrobatreader": "acrobat"}


def kev_matches_app(entry: dict, app_name: str, publisher: str = "") -> bool:
    prod = norm_name(entry.get("product"))
    prod = KEV_PRODUCT_ALIASES.get(prod, prod)
    for k, v in KEV_PRODUCT_ALIASES.items():
        if prod.startswith(k):
            prod = v
    vendor = norm_name(entry.get("vendorProject"))
    app = norm_name(app_name)
    if len(prod) < 4 or not app:
        return False
    vend_ok = not publisher or len(vendor) < 3 or vendor in norm_name(publisher) or vendor in app
    return vend_ok and (prod in app or app == prod)


class WindowsScanner:
    def __init__(self, opts: ScanOptions, log: LogFn, progress: ProgressFn):
        self.opts, self.log, self.progress = opts, log, progress

    def scan(self) -> ScanResult:
        res = ScanResult(platform="Windows")
        self.progress(3, "Reading Windows version, installed updates and applications")
        rc, out, err = run_powershell(PS_SYSINFO, timeout=300)
        info = parse_json_loose(out) or {}
        if not info:
            res.notes.append(f"Could not read system information via PowerShell: {err.strip()[:300]}")
        build = int(info.get("CurrentBuild") or 0)
        ubr = int(info.get("UBR") or 0)
        server = "server" in (info.get("InstallationType") or "").lower()
        os_name = info.get("ProductName") or "Windows"
        if not server and build >= 22000:
            os_name = os_name.replace("Windows 10", "Windows 11")
        hotfixes = {h.get("Id", "").upper() for h in as_list(info.get("HotFixes")) if isinstance(h, dict)}
        apps = [a for a in as_list(info.get("Apps")) if isinstance(a, dict)]
        res.system.update({
            "Computer": info.get("Computer") or socket.gethostname(),
            "Operating system": f"{os_name} {info.get('DisplayVersion') or info.get('ReleaseId') or ''}".strip(),
            "Build": f"10.0.{build}.{ubr}",
            "Architecture": info.get("Arch") or platform.machine(),
            "Installed hotfixes": str(len(hotfixes)),
            "Installed applications": str(len(apps)),
            "Reboot pending": "Yes" if info.get("RebootPending") else "No",
        })
        res.product_terms = sorted({a.get("Name", "") for a in apps} | {"windows"})
        res.extra["apps"] = apps

        # ---- Windows Update ----
        self.progress(10, "Asking Windows Update for missing updates (can take a few minutes)")
        pending_kbs = set()
        rc, out, err = run_powershell(PS_WU, timeout=1200)
        wu = parse_json_loose(out) or {}
        if wu.get("Ok"):
            ups = [u for u in as_list(wu.get("Updates")) if isinstance(u, dict)]
            res.system["Pending Windows updates"] = str(len(ups))
            for u in ups:
                kbs = [f"KB{k}" for k in as_list(u.get("KB")) if k]
                pending_kbs.update(kbs)
                cats = ", ".join(as_list(u.get("Categories")))
                sev = normalize_severity(u.get("Severity"))
                if sev == "Unknown" and re.search(r"security|critical", cats, re.I):
                    sev = "High" if "Security" in cats else "Medium"
                res.findings.append(Finding(
                    id=kbs[0] if kbs else (u.get("Title") or "Update")[:40], title=u.get("Title", ""),
                    package=cats or "Windows Update", installed="Not installed", fixed=", ".join(kbs),
                    severity=sev, cves=[c for c in as_list(u.get("CVEs")) if c], update_ready="Yes",
                    source="Windows Update", remediation="Install from Settings > Windows Update",
                    urls=[u["Url"]] if u.get("Url") else []))
            if ups:
                top = min(f.priority for f in res.findings)
                res.actions.append(Action(
                    top, f"Install {len(ups)} pending Windows updates",
                    "Windows Update already has these ready: " + ", ".join(sorted(pending_kbs)[:12]),
                    ["start ms-settings:windowsupdate",
                     "UsoClient StartInteractiveScan   # from an elevated prompt, triggers a scan/install"],
                    related=[f for f in res.findings if f.source == "Windows Update"]))
        else:
            res.notes.append("Windows Update query failed: " + (wu.get("Error") or err.strip() or "no output")[:300])

        # ---- MSRC Patch Tuesday data ----
        try:
            self.msrc_check(res, info, build, ubr, hotfixes, pending_kbs, server)
        except Exception as e:
            res.notes.append(f"MSRC Security Update Guide lookup failed: {e}")
            self.log(traceback.format_exc())

        # ---- winget ----
        self.progress(70, "Checking applications for available upgrades (winget)")
        self.winget_check(res)
        res.extra["updates_available"] = len(pending_kbs) + sum(1 for f in res.findings if f.source == "winget")

        if info.get("RebootPending"):
            res.actions.append(Action(2, "Restart Windows to finish installing updates",
                                      "Installed updates are not active until the restart completes.",
                                      ["shutdown /r /t 0"]))
        return res

    # -------------------------------------------------------------------------
    @staticmethod
    def product_candidates(info: dict, build: int, server: bool) -> Tuple[str, List[str]]:
        disp = info.get("DisplayVersion") or info.get("ReleaseId") or ""
        arch = (info.get("Arch") or "AMD64").upper()
        arch_s = {"AMD64": "x64-based Systems", "ARM64": "ARM64-based Systems", "X86": "32-bit Systems"}.get(arch, "x64-based Systems")
        if server:
            yr = {14393: "2016", 17763: "2019", 20348: "2022", 26100: "2025"}.get(build, "")
            core = "core" in (info.get("InstallationType") or "").lower()
            base = f"Windows Server {yr}"
            return base, [base + (" (Server Core installation)" if core else ""), base]
        osn = "Windows 11" if build >= 22000 else "Windows 10"
        return osn, [f"{osn} Version {disp} for {arch_s}", f"{osn} for {arch_s}"]

    def msrc_check(self, res, info, build, ubr, hotfixes, pending_kbs, server) -> None:
        self.progress(30, "Downloading Microsoft Patch Tuesday data (MSRC)")
        rel = CACHE.get("msrc:updates", 6 * 3600)
        if rel is None:
            rel = http_json(f"{MSRC_API}/updates", timeout=60)
            CACHE.set("msrc:updates", rel)
        releases = sorted(as_list(rel.get("value")), key=lambda r: r.get("InitialReleaseDate", ""), reverse=True)
        releases = [r for r in releases if r.get("InitialReleaseDate", "") <= dt.datetime.utcnow().isoformat()]
        months = max(1, min(12, self.opts.msrc_months))
        base, candidates = self.product_candidates(info, build, server)
        if self.opts.windows_product:
            candidates = [self.opts.windows_product]
        cur = (10, 0, build, ubr)
        unpatched: Dict[str, Finding] = {}
        patched_count, all_products = 0, set()
        latest_has_fix = None
        for i, r in enumerate(releases[:months]):
            rid = r.get("ID")
            self.progress(30 + 35 * i / months, f"MSRC release {rid}")
            doc = CACHE.get(f"msrc:doc:{rid}", 12 * 3600)
            if doc is None:
                doc = http_json(f"{MSRC_API}/cvrf/{rid}", timeout=180)
                CACHE.set(f"msrc:doc:{rid}", doc)
            prods = {}
            _walk_products(doc.get("ProductTree") or {}, prods)
            all_products.update(n for n in prods.values() if n.startswith("Windows"))
            pid = None
            for cand in candidates:
                pid = next((k for k, v in prods.items() if v.lower() == cand.lower()), None)
                if pid:
                    break
            if not pid and not self.opts.windows_product:
                arch_frag = candidates[0].split(" for ")[-1] if " for " in candidates[0] else ""
                disp = info.get("DisplayVersion") or ""
                pid = next((k for k, v in prods.items() if v.startswith(base) and disp in v and arch_frag in v), None)
            if not pid:
                if i == 0:
                    res.notes.append(f"Your Windows edition ({candidates[0]}) is not listed in Microsoft's "
                                     f"{rid} release - it may be out of support.")
                continue
            res.system["MSRC product"] = prods[pid]
            hits = 0
            for v in as_list(doc.get("Vulnerability")):
                rems = [m for m in as_list(v.get("Remediations"))
                        if m.get("Type") == 2 and pid in as_list(m.get("ProductID"))]
                if not rems:
                    continue
                hits += 1
                cve = v.get("CVE", "")
                kbs = sorted({str((m.get("Description") or {}).get("Value", "")) for m in rems
                              if str((m.get("Description") or {}).get("Value", "")).isdigit()})
                fixed_builds = [m.get("FixedBuild") for m in rems if m.get("FixedBuild")]
                fb = max(fixed_builds, key=version_key) if fixed_builds else ""
                fbk = tuple(version_key(fb))
                if len(fbk) == 4 and fbk[2] == build:
                    is_patched = cur >= fbk
                elif len(fbk) == 4 and fbk[2] < build:
                    is_patched = True
                else:
                    is_patched = any(f"KB{k}" in hotfixes for k in kbs)
                if is_patched:
                    patched_count += 1
                    continue
                sev, exploited, score = "Unknown", False, None
                for t in as_list(v.get("Threats")):
                    pids = as_list(t.get("ProductID"))
                    desc = str((t.get("Description") or {}).get("Value", ""))
                    if t.get("Type") == 3 and (not pids or pid in pids):
                        sev = normalize_severity(desc)
                    if t.get("Type") == 1 and "exploited:yes" in desc.lower().replace(" ", ""):
                        exploited = True
                for s in as_list(v.get("CVSSScoreSets")):
                    if pid in as_list(s.get("ProductID")) and s.get("BaseScore") is not None:
                        score = float(s["BaseScore"])
                if cve in unpatched:
                    continue
                ready = any(f"KB{k}" in pending_kbs for k in kbs)
                unpatched[cve] = Finding(
                    id=cve, title=str((v.get("Title") or {}).get("Value", "")), package=prods[pid],
                    installed=f"10.0.{build}.{ubr}", fixed=(fb or "") + (f" (KB{', KB'.join(kbs)})" if kbs else ""),
                    severity=sev if sev != "Unknown" else severity_from_score(score), cvss=score, cves=[cve],
                    kev=exploited, kev_note="Microsoft reports exploitation detected" if exploited else "",
                    update_ready="Yes" if ready else "Check WU", source=f"MSRC {rid}",
                    remediation=(f"Install KB{', KB'.join(kbs)} (or any newer cumulative update) via Windows Update"
                                 if kbs else "Install the latest cumulative update"),
                    urls=[f"https://msrc.microsoft.com/update-guide/vulnerability/{cve}"]
                    + [f"https://www.catalog.update.microsoft.com/Search.aspx?q=KB{k}" for k in kbs[:2]])
            if i == 0:
                latest_has_fix = hits > 0
                res.notes.append(f"Latest Patch Tuesday ({rid}): {hits} vulnerabilities apply to {prods[pid]}.")
        res.extra["msrc_products"] = sorted(all_products)
        res.system["MSRC months checked"] = str(months)
        res.system["MSRC CVEs already patched"] = str(patched_count)
        res.findings.extend(unpatched.values())
        if unpatched:
            kbs = sorted({k for f in unpatched.values() for k in re.findall(r"KB\d+", f.fixed)},
                         key=version_key, reverse=True)
            n_expl = sum(1 for f in unpatched.values() if f.kev)
            res.actions.append(Action(
                min(f.priority for f in unpatched.values()),
                f"Install the latest Windows cumulative update ({len(unpatched)} unpatched CVEs"
                + (f", {n_expl} exploited in the wild)" if n_expl else ")"),
                "Windows updates are cumulative: installing the newest one fixes all of these. Most recent KB: "
                + (kbs[0] if kbs else "see Windows Update"),
                ["start ms-settings:windowsupdate"],
                [f"https://www.catalog.update.microsoft.com/Search.aspx?q={kbs[0]}"] if kbs else [],
                related=list(unpatched.values())))
        if latest_has_fix is None and not server:
            res.actions.append(Action(1, "Your Windows version may no longer receive security updates",
                                      "It wasn't found in Microsoft's latest security release. Upgrade to a "
                                      "supported feature update (Settings > Windows Update), or enrol in "
                                      "Extended Security Updates if you're on Windows 10.",
                                      ["start ms-settings:windowsupdate"],
                                      ["https://learn.microsoft.com/windows/release-health/"]))

    def winget_check(self, res: ScanResult) -> None:
        exe = shutil.which("winget")
        if not exe:
            res.notes.append("winget isn't available, so third-party application versions weren't checked.")
            return
        rc, out, err = run_cmd([exe, "upgrade", "--include-unknown", "--accept-source-agreements",
                                "--disable-interactivity"], timeout=300)
        apps = parse_winget_table(out)
        res.system["Apps with upgrades (winget)"] = str(len(apps))
        if not apps:
            return
        kev = res.extra.get("kev_cache") or load_kev(self.log)
        res.extra["kev_cache"] = kev
        cutoff = (dt.date.today() - dt.timedelta(days=365)).isoformat()
        recent = [k for k in kev if k.get("dateAdded", "") >= cutoff]
        publishers = {a.get("Name", ""): a.get("Publisher", "") for a in res.extra.get("apps", [])}
        for a in apps:
            pub = publishers.get(a["name"], "")
            hits = [k for k in recent if kev_matches_app(k, a["name"], pub)]
            f = Finding(id=f"APP:{a['id']}", title="Outdated application - newer version available",
                        package=a["name"], installed=a["version"], fixed=a["available"],
                        severity="Unknown", update_ready="Yes", source="winget",
                        remediation=f'winget upgrade --id "{a["id"]}" -e')
            if hits:
                f.cves = [k["cveID"] for k in hits]
                f.kev = True
                f.severity = "High"
                f.title = (f"Outdated - {len(hits)} actively exploited CVE(s) in this product in the last year")
                f.kev_note = "; ".join(f"{k['cveID']} ({k.get('dateAdded')})" for k in hits[:5])
            res.findings.append(f)
        kev_apps = [f for f in res.findings if f.source == "winget" and f.kev]
        if kev_apps:
            res.actions.append(Action(1, f"Update {len(kev_apps)} apps with actively exploited vulnerabilities",
                                      ", ".join(f.package for f in kev_apps),
                                      [f.remediation for f in kev_apps]))
        res.actions.append(Action(3 if not kev_apps else 2, f"Update {len(apps)} outdated applications",
                                  "Third-party apps (browsers, PDF readers, runtimes) are a common attack route.",
                                  ["winget upgrade --all --include-unknown"]))


def _walk_products(node, out: Dict[str, str]) -> None:
    if isinstance(node, dict):
        if "ProductID" in node and "Value" in node and isinstance(node.get("Value"), str):
            out[str(node["ProductID"])] = node["Value"]
        for v in node.values():
            if isinstance(v, (dict, list)):
                _walk_products(v, out)
    elif isinstance(node, list):
        for v in node:
            _walk_products(v, out)


def parse_winget_table(out: str) -> List[dict]:
    lines = [l.split("\r")[-1].rstrip() for l in (out or "").splitlines()]
    hdr_i = next((i for i, l in enumerate(lines)
                  if re.search(r"\bName\b", l) and re.search(r"\bId\b", l) and "Version" in l and "Available" in l), None)
    if hdr_i is None:
        return []
    hdr = lines[hdr_i]
    cols = ["Name", "Id", "Version", "Available", "Source"]
    pos = [re.search(r"\b" + c + r"\b", hdr).start() if re.search(r"\b" + c + r"\b", hdr) else -1 for c in cols]
    apps = []
    for l in lines[hdr_i + 2:]:
        if not l.strip() or re.match(r"^\d+\s+(upgrade|package)", l.strip(), re.I):
            break

        def col(k):
            if pos[k] < 0:
                return ""
            end = next((p for p in pos[k + 1:] if p > 0), None)
            return l[pos[k]:end].strip()

        name, ident, ver, avail = col(0), col(1), col(2), col(3)
        if ident and avail:
            apps.append({"name": name.rstrip("…").strip(), "id": ident, "version": ver, "available": avail})
    return apps


# =============================================================================
# Orchestration + enrichment
# =============================================================================
def summarize(res: ScanResult) -> dict:
    act = [f for f in res.findings if f.fix_available and not f.minor]
    ready_issues = [f for f in act if f.update_ready.startswith("Yes")]
    ready_pkgs = {b for f in ready_issues for b in (f.binaries or [f.package])}
    return {
        "p": {p: sum(1 for f in act if f.priority == p) for p in (1, 2, 3, 4)},
        "kev": sum(1 for f in res.findings if f.kev),
        "updates": res.extra.get("updates_available", len(ready_pkgs)),
        "ready_issues": len(ready_issues),
        "watch": sum(1 for f in res.findings if f.watch),
        "minor": sum(1 for f in res.findings if f.minor),
        "total": len(res.findings),
    }


def kev_relevant(entry: dict, res: ScanResult, terms_norm: List[str]) -> bool:
    vendor = (entry.get("vendorProject") or "").lower()
    product = (entry.get("product") or "").lower()
    if res.platform == "Windows":
        if vendor == "microsoft" and re.search(r"windows|win32k|mshtml|smartscreen|internet explorer|"
                                               r"edge|\.net|defender|kernel|office|outlook|word|excel", product):
            return True
        return any(kev_matches_app(entry, t) for t in res.product_terms if len(t) >= 4)
    if vendor == "linux":
        return True
    p = norm_name(product)
    p = KEV_PRODUCT_ALIASES.get(p, p)
    if len(p) < 4:
        return False
    return any(t == p or (len(p) >= 5 and t.startswith(p)) for t in terms_norm)


def run_scan(opts: ScanOptions, log: LogFn, progress: ProgressFn) -> ScanResult:
    started = dt.datetime.now()
    if IS_WINDOWS:
        scanner = WindowsScanner(opts, log, progress)
    elif IS_LINUX:
        scanner = LinuxScanner(opts, log, progress)
    else:
        raise RuntimeError(f"Unsupported platform: {sys.platform}. PatchWatch supports Linux and Windows.")
    res = scanner.scan()
    res.started = started.strftime("%Y-%m-%d %H:%M:%S")

    # --- fill severity gaps from upstream CVE records (NVD data mirrored in OSV) ---
    need = [f for f in res.findings if f.severity == "Unknown" and f.cvss is None and not f.minor]
    need.sort(key=lambda f: not f.fix_available)        # things you can act on first
    unknown, seen_c = [], set()
    for f in need:
        for c in f.cves:
            if c not in seen_c:
                seen_c.add(c)
                unknown.append(c)
    unknown = unknown[: opts.max_cve_lookups]
    if unknown:
        progress(70, f"Looking up CVSS scores for {len(unknown)} CVEs")
        recs = fetch_many(unknown, osv_get_vuln, workers=16,
                          progress=lambda n, t: progress(70 + 12 * n / t, f"CVSS lookups {n}/{t}"))
        scores = {}
        for c, v in recs.items():
            if v:
                sev, sc = osv_severity(v)
                scores[c] = (sev, sc)
        for f in res.findings:
            if f.severity != "Unknown" or f.cvss is not None:
                continue
            best = None
            for c in f.cves:
                s = scores.get(c)
                if s and (best is None or (s[1] or 0) > (best[1] or 0)):
                    best = s
            if best:
                f.severity, f.cvss = best
                f.severity_source = f.severity_source or "generic CVSS score"

    # --- CISA KEV ---
    progress(84, "Checking CISA Known Exploited Vulnerabilities catalog")
    kev = res.extra.get("kev_cache") or load_kev(log)
    kev_by_cve = {k.get("cveID"): k for k in kev}
    for f in res.findings:
        for c in f.cves:
            k = kev_by_cve.get(c)
            if k:
                f.kev = True
                note = (f"CISA KEV: {c} added {k.get('dateAdded')}, federal patch deadline {k.get('dueDate')}"
                        + ("; used in ransomware" if k.get("knownRansomwareCampaignUse") == "Known" else ""))
                f.kev_note = (f.kev_note + "; " if f.kev_note else "") + note

    # --- EPSS ---
    if opts.use_epss:
        all_cves = sorted({c for f in res.findings for c in f.cves})[:3000]
        if all_cves:
            progress(90, f"Fetching exploit-probability scores (EPSS) for {len(all_cves)} CVEs")
            epss = load_epss(all_cves, log)
            for f in res.findings:
                vals = [epss[c] for c in f.cves if c in epss]
                if vals:
                    f.epss = max(vals)

    # --- latest exploited advisories relevant to this machine ---
    cutoff = (dt.date.today() - dt.timedelta(days=120)).isoformat()
    terms_norm = [norm_name(t) for t in res.product_terms if t]
    my_cves = {c for f in res.findings for c in f.cves}
    for k in sorted(kev, key=lambda k: k.get("dateAdded", ""), reverse=True):
        if k.get("dateAdded", "") < cutoff:
            break
        res.advisories.append({
            "date": k.get("dateAdded", ""), "cve": k.get("cveID", ""), "vendor": k.get("vendorProject", ""),
            "product": k.get("product", ""), "name": k.get("vulnerabilityName", ""),
            "due": k.get("dueDate", ""), "ransomware": k.get("knownRansomwareCampaignUse", ""),
            "description": k.get("shortDescription", ""), "action": k.get("requiredAction", ""),
            "status": "AFFECTS YOU" if k.get("cveID") in my_cves else
                      ("Possibly relevant" if kev_relevant(k, res, terms_norm) else ""),
        })
    res.extra.pop("kev_cache", None)
    res.extra.pop("apps", None)

    res.findings.sort(key=Finding.sort_key)
    for a in res.actions:
        if a.related:
            a.priority = min([a.priority] + [f.priority for f in a.related])
            n_kev = sum(1 for f in a.related if f.kev)
            if n_kev and "exploited" not in a.title:
                a.title += f" - {n_kev} actively exploited"
    res.actions.sort(key=lambda a: a.priority)
    sm = summarize(res)
    log("To fix now: " + ", ".join(f"{PRIORITY_LABELS[p]}={n}" for p, n in sm["p"].items())
        + f" | watch list (no fix yet)={sm['watch']} | minor={sm['minor']} | updates to install={sm['updates']}")
    res.finished = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    progress(100, f"Scan complete - {sm['updates']} updates to install (fixing {sm['ready_issues']} issues), "
                  f"{sm['watch']} on the watch list")
    return res


# =============================================================================
# Exports
# =============================================================================
def export_json(res: ScanResult, path: str) -> None:
    with open(path, "w", encoding="utf-8") as f:
        json.dump(res.to_dict(), f, indent=2)


def export_csv(res: ScanResult, path: str) -> None:
    cols = ["priority", "id", "title", "package", "installed", "fixed", "update_ready", "severity",
            "cvss", "epss", "kev", "kev_note", "cves", "advisories", "source", "remediation"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for fd in (x.to_dict() for x in res.findings):
            w.writerow([";".join(fd[c]) if isinstance(fd[c], list) else fd[c] for c in cols])


def export_html(res: ScanResult, path: str) -> None:
    e = html.escape
    colors = {1: "#b91c1c", 2: "#c2410c", 3: "#a16207", 4: "#1d4ed8"}
    sm = summarize(res)
    counts = sm["p"]
    parts = [f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>{APP_NAME} report - {e(res.system.get('Hostname') or res.system.get('Computer') or '')}</title>
<style>
body{{font:14px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;margin:32px auto;max-width:1200px;color:#1f2937;padding:0 16px}}
h1{{margin:0}} h2{{margin-top:32px;border-bottom:1px solid #e5e7eb;padding-bottom:4px}}
.muted{{color:#6b7280}} table{{border-collapse:collapse;width:100%;font-size:13px}}
th,td{{text-align:left;padding:6px 8px;border-bottom:1px solid #f1f5f9;vertical-align:top}} th{{background:#f8fafc}}
.cards{{display:flex;gap:12px;margin:16px 0}} .card{{border-radius:8px;padding:10px 16px;color:#fff;min-width:110px}}
.card b{{font-size:24px;display:block}} pre{{background:#0f172a;color:#e2e8f0;padding:10px;border-radius:6px;overflow:auto}}
.pill{{color:#fff;border-radius:999px;padding:1px 8px;font-size:12px;white-space:nowrap}} .kev{{color:#b91c1c;font-weight:600}}
</style></head><body>
<h1>{APP_NAME} vulnerability &amp; patch report</h1>
<div class="muted">{e(res.system.get('Operating system', ''))} · scanned {e(res.finished)}</div>
<div class="cards">"""]
    parts.append(f'<div class="card" style="background:#047857"><b>{sm["updates"]}</b>Updates to install '
                 f'(fix {sm["ready_issues"]} issues)</div>')
    for p in (1, 2, 3, 4):
        parts.append(f'<div class="card" style="background:{colors[p]}"><b>{counts[p]}</b>{PRIORITY_LABELS[p]}</div>')
    parts.append(f'<div class="card" style="background:#475569"><b>{sm["watch"]}</b>Watch list (no fix yet)</div>')
    parts.append(f'</div><p class="muted">Priority counts are issues you can fix now. {sm["minor"]} issues your '
                 'distribution rates unimportant are left out of the tables.</p><h2>System</h2><table>')
    for k, v in res.system.items():
        parts.append(f"<tr><th>{e(k)}</th><td>{e(str(v))}</td></tr>")
    parts.append("</table>")
    if res.notes:
        parts.append("<h2>Notes</h2><ul>" + "".join(f"<li>{e(n)}</li>" for n in res.notes) + "</ul>")
    parts.append("<h2>Recommended actions</h2>")
    for a in res.actions:
        parts.append(f'<h3><span class="pill" style="background:{colors[a.priority]}">{PRIORITY_LABELS[a.priority]}</span> {e(a.title)}</h3>')
        if a.detail:
            parts.append(f"<p>{e(a.detail)}</p>")
        if a.commands:
            parts.append("<pre>" + e("\n".join(a.commands)) + "</pre>")
        for l in a.links:
            parts.append(f'<p><a href="{e(l)}">{e(l)}</a></p>')
    def table(title, items):
        if not items:
            return
        parts.append(f"<h2>{e(title)} ({len(items)})</h2><table><tr><th>Priority</th><th>ID</th><th>Package / product</th>"
                     "<th>Installed</th><th>Fixed in</th><th>Ready</th><th>Severity</th><th>CVSS</th><th>EPSS</th>"
                     "<th>Summary</th></tr>")
        for f in items:
            row(f)
        parts.append("</table>")

    def row(f):
        link = f"https://nvd.nist.gov/vuln/detail/{f.id}" if f.id.startswith("CVE-") else (f.urls[0] if f.urls else "")
        idcell = f'<a href="{e(link)}">{e(f.id)}</a>' if link else e(f.id)
        parts.append(
            f'<tr><td><span class="pill" style="background:{colors[f.priority]}">{f.priority_label}</span></td>'
            f"<td>{idcell}{'<div class=kev>Exploited</div>' if f.kev else ''}{'<div><b>NEW</b></div>' if f.is_new else ''}</td>"
            f"<td>{e(f.package)}</td><td>{e(f.installed)}</td><td>{e(f.fixed or 'no fix yet')}</td>"
            f"<td>{e(f.update_ready)}</td><td>{e(f.severity)}</td><td>{'' if f.cvss is None else f.cvss}</td>"
            f"<td>{'' if f.epss is None else f'{f.epss:.1%}'}</td><td>{e(f.title)}</td></tr>")

    table("Fixable now", [f for f in res.findings if f.fix_available and (not f.minor or f.kev)])
    table("Watch list - no fix released yet", [f for f in res.findings if f.watch])
    rel = [a for a in res.advisories if a["status"]]
    if rel:
        parts.append("<h2>Recently exploited vulnerabilities relevant to this system (CISA KEV)</h2><table>"
                     "<tr><th>Added</th><th>CVE</th><th>Vendor / product</th><th>Name</th><th>Status</th></tr>")
        for a in rel:
            parts.append(f"<tr><td>{e(a['date'])}</td><td>{e(a['cve'])}</td><td>{e(a['vendor'])} {e(a['product'])}</td>"
                         f"<td>{e(a['name'])}</td><td>{e(a['status'])}</td></tr>")
        parts.append("</table>")
    parts.append(f'<p class="muted">Generated by {APP_NAME} {APP_VERSION}. Data: OSV.dev, distribution security '
                 'trackers, Microsoft MSRC, CISA KEV, FIRST EPSS.</p></body></html>')
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(parts))


def export_any(res: ScanResult, path: str) -> None:
    ext = os.path.splitext(path)[1].lower()
    {".json": export_json, ".csv": export_csv}.get(ext, export_html)(res, path)



# =============================================================================
# Background mode: change tracking, notifications, scheduling
# =============================================================================
DEFAULT_SETTINGS = {"interval_hours": 6, "notify_level": 2}
NOTIFY_LEVELS = {1: "Urgent only (P1)", 2: "Urgent and high (P1-P2)", 3: "Up to medium (P1-P3)",
                 4: "Everything with a fix (P1-P4)"}


def _read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write_json(path, data) -> None:
    tmp = path + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        os.replace(tmp, path)
    except OSError:
        pass


def load_settings() -> dict:
    s = dict(DEFAULT_SETTINGS)
    s.update(_read_json(SETTINGS_FILE, {}))
    return s


def save_settings(s: dict) -> None:
    _write_json(SETTINGS_FILE, s)


def finding_key(f: Finding) -> str:
    return f"{f.id}|{f.package}"


def update_seen(res: ScanResult) -> List[Finding]:
    """Remember what has been seen before. Returns findings never seen until now.
    The very first scan only records a baseline (nothing is 'new')."""
    state = _read_json(SEEN_FILE, {})
    seen = state.get("seen") or {}
    first_run = not seen and not state.get("baseline")
    today = dt.date.today().isoformat()
    recent = (dt.date.today() - dt.timedelta(days=7)).isoformat()
    new: List[Finding] = []
    for f in res.findings:
        k = finding_key(f)
        first, _last = seen.get(k, [None, None])
        if first is None:
            first = today
            if not first_run:
                new.append(f)
        seen[k] = [first, today]
        f.first_seen = first
        f.is_new = (not first_run) and first >= recent
    # forget items not seen for 30 days (fixed); keep recent ones so a failed scan can't cause a flood
    cutoff = (dt.date.today() - dt.timedelta(days=30)).isoformat()
    seen = {k: v for k, v in seen.items() if v[1] >= cutoff}
    _write_json(SEEN_FILE, {"baseline": state.get("baseline") or today, "seen": seen})
    res.extra["first_run"] = first_run
    res.extra["new_count"] = len(new)
    return new


def file_logger(echo: bool = False) -> LogFn:
    def log(m: str) -> None:
        line = f"{dt.datetime.now():%Y-%m-%d %H:%M:%S} {m}"
        if echo:
            print(line, file=sys.stderr)
        try:
            if os.path.exists(LOG_FILE) and os.path.getsize(LOG_FILE) > 1_000_000:
                os.replace(LOG_FILE, LOG_FILE + ".1")
            with open(LOG_FILE, "a", encoding="utf-8") as f:
                f.write(line + "\n")
        except OSError:
            pass
    return log


PS_TOAST = r"""
$title = '__TITLE__'; $body = '__BODY__'
try {
  [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
  $tpl = [Windows.UI.Notifications.ToastNotificationManager]::GetTemplateContent([Windows.UI.Notifications.ToastTemplateType]::ToastText02)
  $n = $tpl.GetElementsByTagName('text')
  [void]$n.Item(0).AppendChild($tpl.CreateTextNode($title))
  [void]$n.Item(1).AppendChild($tpl.CreateTextNode($body))
  $app = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
  [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($app).Show([Windows.UI.Notifications.ToastNotification]::new($tpl))
} catch {
  Add-Type -AssemblyName System.Windows.Forms, System.Drawing
  $ni = New-Object System.Windows.Forms.NotifyIcon
  $ni.Icon = [System.Drawing.SystemIcons]::Warning; $ni.Visible = $true
  $ni.ShowBalloonTip(15000, $title, $body, 'Warning'); Start-Sleep -Seconds 16; $ni.Dispose()
}
"""


def notify(title: str, body: str, urgent: bool = False) -> bool:
    """Desktop notification: Windows toast, or notify-send on Linux."""
    try:
        if IS_WINDOWS:
            esc = lambda x: x.replace("'", "''").replace("\r", "")
            rc, _, _ = run_powershell(PS_TOAST.replace("__TITLE__", esc(title)).replace("__BODY__", esc(body)), timeout=60)
            return rc == 0
        if shutil.which("notify-send"):
            env_ok = os.environ.get("DBUS_SESSION_BUS_ADDRESS") or os.path.exists(f"/run/user/{os.getuid()}/bus")
            if not os.environ.get("DBUS_SESSION_BUS_ADDRESS") and env_ok:
                os.environ["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path=/run/user/{os.getuid()}/bus"
            rc, _, _ = run_cmd(["notify-send", "-a", APP_NAME, "-u", "critical" if urgent else "normal",
                                "-i", "security-high", title, body], timeout=30)
            return rc == 0
    except Exception:
        pass
    return False


def background_check(echo: bool = False) -> int:
    """One quiet scan: compare with last time, save reports, notify about new issues."""
    log = file_logger(echo)
    try:
        if os.path.exists(LOCK_FILE) and time.time() - os.path.getmtime(LOCK_FILE) < 2 * 3600:
            log("Another check is already running - skipping.")
            return 0
        with open(LOCK_FILE, "w") as f:
            f.write(str(os.getpid()))
    except OSError:
        pass
    try:
        settings = load_settings()
        log("Background check started")
        res = run_scan(ScanOptions(), log, lambda p, m=None: None)
        new = update_seen(res)
        export_html(res, LATEST_REPORT)
        export_json(res, LATEST_JSON)
        level = int(settings.get("notify_level", 2))
        important = [f for f in new if f.priority <= level and (f.fix_available or f.kev)]
        log(f"Done: {len(res.findings)} findings, {len(new)} new, {len(important)} worth notifying")
        if res.extra.get("first_run"):
            n1 = sum(1 for f in res.findings if f.priority == 1 and f.fix_available)
            n2 = sum(1 for f in res.findings if f.priority == 2 and f.fix_available)
            notify(f"{APP_NAME} is now watching this computer",
                   f"First check done: {n1} urgent and {n2} high-priority issues have fixes available. "
                   f"Open {APP_NAME} for details.", urgent=n1 > 0)
        elif important:
            important.sort(key=Finding.sort_key)
            n_kev = sum(1 for f in important if f.kev)
            title = f"{len(important)} new security issue{'s' if len(important) != 1 else ''} on this computer"
            if n_kev:
                title += f" ({n_kev} actively exploited)"
            lines = [f"{f.id} in {f.package}" + (" - exploited" if f.kev else "") for f in important[:3]]
            if len(important) > 3:
                lines.append(f"...and {len(important) - 3} more")
            lines.append(f"Open {APP_NAME} to see the fixes.")
            notify(title, "\n".join(lines), urgent=any(f.priority == 1 for f in important))
        return 0
    except Exception:
        log("Background check failed:\n" + traceback.format_exc())
        return 1
    finally:
        try:
            os.remove(LOCK_FILE)
        except OSError:
            pass


def check_command(windowless: bool = True) -> List[str]:
    if getattr(sys, "frozen", False):  # running as a PyInstaller exe: schedule the exe itself
        return [sys.executable, "--check"]
    exe = sys.executable
    if IS_WINDOWS and windowless:
        cand = os.path.join(os.path.dirname(exe), "pythonw.exe")
        if os.path.exists(cand):
            exe = cand
    return [exe, os.path.abspath(__file__), "--check"]


def start_check_detached() -> None:
    cmd = check_command()
    if IS_WINDOWS:
        flags = getattr(subprocess, "DETACHED_PROCESS", 0) | getattr(subprocess, "CREATE_NO_WINDOW", 0)
        subprocess.Popen(cmd, creationflags=flags, close_fds=True)
    else:
        subprocess.Popen(cmd, start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


SYSTEMD_DIR = os.path.expanduser("~/.config/systemd/user")
CRON_TAG = "# patchwatch-background-check"


def _ps_quote(x: str) -> str:
    return "'" + x.replace("'", "''") + "'"


def install_schedule(hours: int) -> Tuple[bool, str]:
    hours = max(1, min(48, int(hours)))
    s = load_settings()
    s["interval_hours"] = hours
    save_settings(s)
    cmd = check_command()
    if IS_WINDOWS:
        args = " ".join(subprocess.list2cmdline([a]) for a in cmd[1:])
        script = f"""
$ErrorActionPreference = 'Stop'
$a = New-ScheduledTaskAction -Execute {_ps_quote(cmd[0])} -Argument {_ps_quote(args)}
$rep = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Hours {hours})
$st = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable `
      -ExecutionTimeLimit (New-TimeSpan -Hours 1) -MultipleInstances IgnoreNew
$d = '{APP_NAME}: checks this PC for missing security updates every {hours} hours'
try {{
  $logon = New-ScheduledTaskTrigger -AtLogOn -User "$env:USERDOMAIN\\$env:USERNAME"
  $logon.Delay = 'PT5M'
  Register-ScheduledTask -TaskName '{TASK_NAME}' -Action $a -Trigger @($rep, $logon) -Settings $st -Description $d -Force | Out-Null
  'ok: every {hours} hours and 5 minutes after you sign in'
}} catch {{
  Register-ScheduledTask -TaskName '{TASK_NAME}' -Action $a -Trigger $rep -Settings $st -Description $d -Force | Out-Null
  'ok: every {hours} hours'
}}
"""
        rc, out, err = run_powershell(script, timeout=120)
        if rc == 0 and "ok" in out:
            return True, f"Scheduled with Windows Task Scheduler ({out.strip()[4:]})."
        return False, f"Task Scheduler refused: {(err or out).strip()[:400]}"

    if not IS_LINUX:
        return False, "Background checks are supported on Linux and Windows."
    # Linux: systemd user timer, else cron
    if shutil.which("systemctl"):
        rc, out, err = run_cmd(["systemctl", "--user", "is-system-running"], timeout=20)
        if out.strip() in ("running", "degraded", "starting"):
            os.makedirs(SYSTEMD_DIR, exist_ok=True)
            calendar = f"*-*-* 00/{hours}:00:00" if hours < 24 else "*-*-* 09:00:00"
            with open(os.path.join(SYSTEMD_DIR, "patchwatch.service"), "w") as f:
                f.write(f"[Unit]\nDescription={APP_NAME} vulnerability check\n"
                        "Wants=network-online.target\nAfter=network-online.target\n\n"
                        f"[Service]\nType=oneshot\nExecStart={shlex.join(cmd)}\n"
                        "Nice=15\nIOSchedulingClass=idle\nTimeoutStartSec=1h\n")
            with open(os.path.join(SYSTEMD_DIR, "patchwatch.timer"), "w") as f:
                f.write(f"[Unit]\nDescription=Run {APP_NAME} every {hours} hours\n\n"
                        f"[Timer]\nOnBootSec=10min\nOnCalendar={calendar}\nPersistent=true\n"
                        "RandomizedDelaySec=10min\n\n[Install]\nWantedBy=timers.target\n")
            run_cmd(["systemctl", "--user", "daemon-reload"], timeout=30)
            rc, out, err = run_cmd(["systemctl", "--user", "enable", "--now", "patchwatch.timer"], timeout=30)
            if rc == 0:
                return True, (f"Scheduled with a systemd user timer: every {hours} hours and 10 minutes after "
                              "start-up (while you're logged in).")
    if shutil.which("crontab"):
        rc, cur, _ = run_cmd(["crontab", "-l"], timeout=20)
        lines = [l for l in (cur.splitlines() if rc == 0 else []) if CRON_TAG not in l]
        when = f"{dt.datetime.now().minute} */{hours} * * *" if hours < 24 else "17 9 * * *"
        env = f"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{os.getuid()}/bus DISPLAY=:0"
        lines.append(f"{when} {env} {shlex.join(cmd)} >/dev/null 2>&1 {CRON_TAG}")
        lines.append(f"@reboot sleep 600; {env} {shlex.join(cmd)} >/dev/null 2>&1 {CRON_TAG}")
        rc, _, err = run_cmd(["crontab", "-"], timeout=20, input_text="\n".join(lines) + "\n")
        if rc == 0:
            return True, f"Scheduled with cron: every {hours} hours and 10 minutes after boot."
        return False, f"crontab failed: {err.strip()[:300]}"
    return False, "Neither a systemd user session nor cron is available on this system."


def uninstall_schedule() -> Tuple[bool, str]:
    if IS_WINDOWS:
        rc, out, err = run_powershell(
            f"Unregister-ScheduledTask -TaskName '{TASK_NAME}' -Confirm:$false -ErrorAction Stop; 'ok'", timeout=60)
        return (True, "Background checks turned off.") if "ok" in out else (False, (err or out).strip()[:300] or "No task found.")
    removed = []
    if shutil.which("systemctl") and os.path.exists(os.path.join(SYSTEMD_DIR, "patchwatch.timer")):
        run_cmd(["systemctl", "--user", "disable", "--now", "patchwatch.timer"], timeout=30)
        for n in ("patchwatch.timer", "patchwatch.service"):
            try:
                os.remove(os.path.join(SYSTEMD_DIR, n))
            except OSError:
                pass
        run_cmd(["systemctl", "--user", "daemon-reload"], timeout=30)
        removed.append("systemd timer")
    if shutil.which("crontab"):
        rc, cur, _ = run_cmd(["crontab", "-l"], timeout=20)
        if rc == 0 and CRON_TAG in cur:
            keep = [l for l in cur.splitlines() if CRON_TAG not in l]
            run_cmd(["crontab", "-"], timeout=20, input_text="\n".join(keep) + ("\n" if keep else ""))
            removed.append("cron entry")
    return (True, "Background checks turned off (" + ", ".join(removed) + ").") if removed else \
        (True, "Background checks were not turned on.")


def schedule_status() -> str:
    """Human-readable status of the background schedule."""
    last = ""
    try:
        last = dt.datetime.fromtimestamp(os.path.getmtime(LATEST_JSON)).strftime("%Y-%m-%d %H:%M")
    except OSError:
        pass
    last_s = f" Last background check: {last}." if last else " No background check has run yet."
    if IS_WINDOWS:
        rc, out, _ = run_powershell(
            f"$t = Get-ScheduledTask -TaskName '{TASK_NAME}' -ErrorAction SilentlyContinue; if ($t) {{ "
            f"$i = $t | Get-ScheduledTaskInfo; 'on|' + $t.State + '|' + $i.NextRunTime }} else {{ 'off' }}", timeout=60)
        parts = out.strip().split("|")
        if parts and parts[0] == "on":
            nxt = parts[2] if len(parts) > 2 else "?"
            return f"On (Task Scheduler, {parts[1]}). Next check: {nxt}.{last_s}"
        return "Off." + last_s
    if os.path.exists(os.path.join(SYSTEMD_DIR, "patchwatch.timer")) and shutil.which("systemctl"):
        rc, out, _ = run_cmd(["systemctl", "--user", "is-active", "patchwatch.timer"], timeout=20)
        rc2, nxt, _ = run_cmd(["systemctl", "--user", "show", "patchwatch.timer", "-p",
                               "NextElapseUSecRealtime", "--value"], timeout=20)
        return f"On (systemd timer, {out.strip() or 'unknown'}). Next check: {nxt.strip() or '?'}.{last_s}"
    if shutil.which("crontab"):
        rc, cur, _ = run_cmd(["crontab", "-l"], timeout=20)
        if rc == 0 and CRON_TAG in cur:
            return f"On (cron, every {load_settings().get('interval_hours')} hours).{last_s}"
    return "Off." + last_s


def open_path(path: str) -> None:
    if IS_WINDOWS:
        os.startfile(path)
    elif shutil.which("xdg-open"):
        subprocess.Popen(["xdg-open", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    else:
        webbrowser.open("file://" + os.path.abspath(path))


def platform_label() -> str:
    if IS_LINUX:
        return read_os_release().get("PRETTY_NAME", "Linux")
    if IS_WINDOWS:
        return f"Windows {platform.release()} (build {platform.version()})"
    return platform.platform()


# =============================================================================
# GUI
# =============================================================================
if tk is not None:
    PRIO_COLORS = {1: ("#991b1b", "#fee2e2"), 2: ("#9a3412", "#ffedd5"),
                   3: ("#854d0e", "#fef9c3"), 4: ("#1e40af", "#e0ecff")}
    BG = "#f6f7fb"
    ACCENT = "#2563eb"

    class App(tk.Tk):
        COLS = [("priority", "Priority", 90), ("new", "New", 50), ("id", "ID", 150), ("package", "Package / product", 190),
                ("installed", "Installed", 130), ("fixed", "Fixed in", 150), ("ready", "Update ready", 105),
                ("kev", "Exploited", 85), ("epss", "EPSS", 60), ("cvss", "CVSS", 55),
                ("severity", "Severity", 75), ("title", "Summary", 420)]

        VIEWS = ["Fixable now", "Watch list (no fix yet)", "Everything"]

        def __init__(self):
            super().__init__()
            self.title(f"{APP_NAME} - Vulnerability & Patch Advisor")
            self.geometry("1360x860")
            self.minsize(1000, 620)
            self.configure(bg=BG)
            self.q: "queue.Queue" = queue.Queue()
            self.result: Optional[ScanResult] = None
            self.worker: Optional[threading.Thread] = None
            self._sort = ("priority", False)
            self._link_n = 0
            self._row_map: Dict[str, Finding] = {}
            self._style()
            self._vars()
            self._build()
            self._fill_system_preview()
            self.after(100, self._poll)

        # ---- styling ----
        def _style(self):
            st = ttk.Style(self)
            try:
                st.theme_use("clam")
            except tk.TclError:
                pass
            base_font = ("Segoe UI", 10) if IS_WINDOWS else ("DejaVu Sans", 10)
            self.option_add("*Font", base_font)
            self.fonts = {
                "title": (base_font[0], 18, "bold"), "sub": (base_font[0], 10),
                "big": (base_font[0], 20, "bold"), "small": (base_font[0], 9),
                "mono": ("Consolas", 10) if IS_WINDOWS else ("DejaVu Sans Mono", 10),
                "bold": (base_font[0], 10, "bold"), "h": (base_font[0], 12, "bold"),
            }
            st.configure(".", background=BG)
            st.configure("TFrame", background=BG)
            st.configure("TLabel", background=BG, foreground="#1f2937")
            st.configure("TCheckbutton", background=BG)
            st.configure("Title.TLabel", font=self.fonts["title"], foreground="#0f172a")
            st.configure("Sub.TLabel", font=self.fonts["sub"], foreground="#64748b")
            st.configure("Status.TLabel", foreground="#475569")
            st.configure("Accent.TButton", background=ACCENT, foreground="white", padding=(16, 6),
                         font=self.fonts["bold"], borderwidth=0)
            st.map("Accent.TButton", background=[("disabled", "#93c5fd"), ("active", "#1d4ed8")])
            st.configure("TButton", padding=(10, 5))
            st.configure("Treeview", rowheight=24, background="white", fieldbackground="white")
            st.configure("Treeview.Heading", font=self.fonts["bold"], background="#e2e8f0")
            st.configure("TNotebook", background=BG, borderwidth=0)
            st.configure("TNotebook.Tab", padding=(14, 6))
            st.configure("Horizontal.TProgressbar", background=ACCENT, troughcolor="#e2e8f0", thickness=8)

        def _vars(self):
            self.var_status = tk.StringVar(value="Ready. Click 'Scan now' to check this computer.")
            self.var_view = tk.StringVar(value=self.VIEWS[0])
            self.var_minor = tk.BooleanVar(value=False)
            self.var_kev_only = tk.BooleanVar(value=False)
            self.var_new_only = tk.BooleanVar(value=False)
            self.var_minsev = tk.StringVar(value="All priorities")
            self.var_search = tk.StringVar()
            self.var_months = tk.IntVar(value=3)
            self.var_product = tk.StringVar(value="Auto-detect")
            self.var_relevant = tk.BooleanVar(value=True)
            for v in (self.var_view, self.var_minor, self.var_kev_only, self.var_new_only, self.var_minsev, self.var_search):
                v.trace_add("write", lambda *_: self.refresh_findings())
            self.var_relevant.trace_add("write", lambda *_: self.refresh_kev())

        # ---- layout ----
        def _build(self):
            root = ttk.Frame(self, padding=(16, 12))
            root.pack(fill="both", expand=True)

            head = ttk.Frame(root)
            head.pack(fill="x")
            left = ttk.Frame(head)
            left.pack(side="left")
            ttk.Label(left, text=f"🛡 {APP_NAME}", style="Title.TLabel", font=self.fonts["title"]).pack(anchor="w")
            ttk.Label(left, text=f"Vulnerability & patch advisor  ·  {platform_label()}",
                      style="Sub.TLabel").pack(anchor="w")
            btns = ttk.Frame(head)
            btns.pack(side="right")
            self.btn_scan = ttk.Button(btns, text="Scan now", style="Accent.TButton", command=self.start_scan)
            self.btn_scan.pack(side="left", padx=4)
            ttk.Button(btns, text="Background checks…", command=self.open_background).pack(side="left", padx=4)
            ttk.Button(btns, text="Copy fix commands", command=self.copy_commands).pack(side="left", padx=4)
            ttk.Button(btns, text="Export report…", command=self.export).pack(side="left", padx=4)
            if IS_WINDOWS:
                ttk.Button(btns, text="Open Windows Update",
                           command=lambda: os.startfile("ms-settings:windowsupdate")).pack(side="left", padx=4)

            # summary cards
            cards = ttk.Frame(root)
            cards.pack(fill="x", pady=(12, 8))
            self.card_vars, self.card_labels = {}, {}
            specs = [("ready", "Updates to install"), (1, "Urgent"), (2, "High"), (3, "Medium"), (4, "Low"),
                     ("kev", "Exploited in the wild"), ("watch", "Watch list (no fix yet)")]
            other = {"ready": ("#065f46", "#ecfdf5"), "kev": ("#7f1d1d", "#fff1f2"), "watch": ("#334155", "#f1f5f9")}
            for key, label in specs:
                fg, bg = PRIO_COLORS[key] if isinstance(key, int) else other[key]
                fr = tk.Frame(cards, bg=bg, highlightthickness=1, highlightbackground="#e2e8f0")
                fr.pack(side="left", padx=(0, 10), ipadx=14, ipady=4)
                v, lv = tk.StringVar(value="–"), tk.StringVar(value=label)
                tk.Label(fr, textvariable=v, bg=bg, fg=fg, font=self.fonts["big"]).pack(anchor="w")
                tk.Label(fr, textvariable=lv, bg=bg, fg=fg, font=self.fonts["small"], justify="left").pack(anchor="w")
                self.card_vars[key], self.card_labels[key] = v, lv
                if key == "watch":
                    for w in (fr, *fr.winfo_children()):
                        w.bind("<Button-1>", lambda e: self.var_view.set(self.VIEWS[1]))
                elif key in (1, 2, 3, 4, "ready"):
                    for w in (fr, *fr.winfo_children()):
                        w.bind("<Button-1>", lambda e: self.var_view.set(self.VIEWS[0]))
            ttk.Label(cards, style="Status.TLabel", justify="left", wraplength=230, text=(
                "Urgent–Low count issues you can fix now. The watch list has issues with no fix "
                "released yet - nothing to install, just keep updating.")).pack(side="left", padx=(4, 0))

            # options
            opts = ttk.Frame(root)
            opts.pack(fill="x", pady=(2, 6))
            ttk.Label(opts, text="View:").pack(side="left")
            ttk.Combobox(opts, textvariable=self.var_view, width=22, state="readonly",
                         values=self.VIEWS).pack(side="left", padx=(4, 10))
            ttk.Combobox(opts, textvariable=self.var_minsev, width=13, state="readonly",
                         values=["All priorities", "P1 only", "P1–P2", "P1–P3"]).pack(side="left", padx=(0, 10))
            ttk.Checkbutton(opts, text="Include minor (distro says unimportant)",
                            variable=self.var_minor).pack(side="left")
            ttk.Checkbutton(opts, text="Exploited only", variable=self.var_kev_only).pack(side="left", padx=(12, 0))
            ttk.Checkbutton(opts, text="New only", variable=self.var_new_only).pack(side="left", padx=(12, 0))
            ttk.Label(opts, text="   Search:").pack(side="left")
            ttk.Entry(opts, textvariable=self.var_search, width=24).pack(side="left", padx=4)
            if IS_WINDOWS:
                ttk.Label(opts, text="   Patch Tuesdays to check:").pack(side="left")
                ttk.Spinbox(opts, from_=1, to=12, width=4, textvariable=self.var_months).pack(side="left", padx=4)
                ttk.Label(opts, text="  Product:").pack(side="left")
                self.cmb_product = ttk.Combobox(opts, textvariable=self.var_product, width=46, values=["Auto-detect"])
                self.cmb_product.pack(side="left", padx=4)

            # progress
            prog = ttk.Frame(root)
            prog.pack(fill="x", pady=(0, 6))
            self.progress = ttk.Progressbar(prog, mode="determinate", maximum=100)
            self.progress.pack(fill="x")
            ttk.Label(prog, textvariable=self.var_status, style="Status.TLabel").pack(anchor="w", pady=(3, 0))

            nb = ttk.Notebook(root)
            nb.pack(fill="both", expand=True)
            self.nb = nb

            # findings
            tab = ttk.Frame(nb)
            nb.add(tab, text="  Findings  ")
            pw = ttk.PanedWindow(tab, orient="vertical")
            pw.pack(fill="both", expand=True)
            tf = ttk.Frame(pw)
            self.tree = ttk.Treeview(tf, columns=[c[0] for c in self.COLS], show="headings", selectmode="extended")
            for cid, label, width in self.COLS:
                self.tree.heading(cid, text=label, command=lambda c=cid: self.sort_by(c))
                self.tree.column(cid, width=width, minwidth=40, stretch=(cid == "title"))
            for p, (fg, bg) in PRIO_COLORS.items():
                self.tree.tag_configure(f"p{p}", background=bg, foreground="#111827")
            self.tree.tag_configure("nofix", foreground="#6b7280")
            ys = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
            xs = ttk.Scrollbar(tf, orient="horizontal", command=self.tree.xview)
            self.tree.configure(yscrollcommand=ys.set, xscrollcommand=xs.set)
            self.tree.grid(row=0, column=0, sticky="nsew")
            ys.grid(row=0, column=1, sticky="ns")
            xs.grid(row=1, column=0, sticky="ew")
            tf.rowconfigure(0, weight=1)
            tf.columnconfigure(0, weight=1)
            self.tree.bind("<<TreeviewSelect>>", lambda e: self.show_detail())
            self.tree.bind("<Double-1>", lambda e: self.open_primary())
            self._bind_copy(self.tree, self.copy_rows)
            self._context_menu(self.tree, [
                ("Copy selected rows", self.copy_rows),
                ("Copy ID / CVE", lambda: self._clip("\n".join(f.id for f in self._selected_all()))),
                ("Copy fix command", lambda: self._clip("\n".join(dict.fromkeys(
                    f.remediation for f in self._selected_all() if f.remediation)))),
                ("Copy all rows shown", lambda: self.copy_rows(all_rows=True)),
                None,
                ("Open in browser", self.open_primary)])
            pw.add(tf, weight=3)
            self.detail = self._text(pw, height=10)
            pw.add(self.detail.master, weight=1)

            # actions
            tab = ttk.Frame(nb)
            nb.add(tab, text="  Recommended actions  ")
            self.actions_txt = self._text(tab)
            self.actions_txt.master.pack(fill="both", expand=True)

            # KEV
            tab = ttk.Frame(nb)
            nb.add(tab, text="  Latest exploited (CISA KEV)  ")
            top = ttk.Frame(tab, padding=(0, 6))
            top.pack(fill="x")
            ttk.Checkbutton(top, text="Only show items possibly relevant to this system",
                            variable=self.var_relevant).pack(side="left")
            ttk.Label(top, text="   Vulnerabilities CISA has confirmed are being exploited, added in the last 120 days. "
                                "Double-click for details.", style="Status.TLabel").pack(side="left")
            kf = ttk.Frame(tab)
            kf.pack(fill="both", expand=True)
            kcols = [("date", "Added", 90), ("status", "Status", 120), ("cve", "CVE", 140), ("vendor", "Vendor", 120),
                     ("product", "Product", 160), ("name", "Vulnerability", 420), ("due", "Patch by", 90),
                     ("ransomware", "Ransomware", 90)]
            self.kev_tree = ttk.Treeview(kf, columns=[c[0] for c in kcols], show="headings")
            for cid, label, width in kcols:
                self.kev_tree.heading(cid, text=label)
                self.kev_tree.column(cid, width=width, stretch=(cid == "name"))
            self.kev_tree.tag_configure("you", background="#fee2e2")
            self.kev_tree.tag_configure("rel", background="#fff7ed")
            ks = ttk.Scrollbar(kf, orient="vertical", command=self.kev_tree.yview)
            self.kev_tree.configure(yscrollcommand=ks.set)
            self.kev_tree.pack(side="left", fill="both", expand=True)
            ks.pack(side="right", fill="y")
            self.kev_tree.bind("<Double-1>", lambda e: self.open_kev())
            self.kev_tree.configure(selectmode="extended")
            self._bind_copy(self.kev_tree, self.copy_kev_rows)
            self._context_menu(self.kev_tree, [
                ("Copy selected rows", self.copy_kev_rows),
                ("Copy CVE", lambda: self._clip("\n".join(
                    self.kev_tree.set(i, "cve") for i in self.kev_tree.selection()))),
                None, ("Details / open on NVD", self.open_kev)])

            # system & log
            tab = ttk.Frame(nb)
            nb.add(tab, text="  System  ")
            self.sys_txt = self._text(tab)
            self.sys_txt.master.pack(fill="both", expand=True)
            tab = ttk.Frame(nb)
            nb.add(tab, text="  Log  ")
            self.log_txt = self._text(tab, mono=True)
            self.log_txt.master.pack(fill="both", expand=True)

        def _text(self, parent, height=None, mono=False) -> tk.Text:
            fr = ttk.Frame(parent)
            t = tk.Text(fr, wrap="word", relief="flat", padx=12, pady=10, bg="white", fg="#1f2937",
                        font=self.fonts["mono"] if mono else None, height=height or 20,
                        highlightthickness=1, highlightbackground="#e2e8f0")
            sb = ttk.Scrollbar(fr, orient="vertical", command=t.yview)
            t.configure(yscrollcommand=sb.set)
            t.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")
            t.tag_configure("h", font=self.fonts["h"], spacing1=10, spacing3=4)
            t.tag_configure("b", font=self.fonts["bold"])
            t.tag_configure("muted", foreground="#64748b")
            t.tag_configure("code", font=self.fonts["mono"], background="#0f172a", foreground="#e2e8f0",
                            lmargin1=16, lmargin2=16, spacing1=2, spacing3=2)
            t.tag_configure("link", foreground=ACCENT, underline=True)
            t.tag_configure("kev", foreground="#b91c1c", font=self.fonts["bold"])
            for p, (fg, bg) in PRIO_COLORS.items():
                t.tag_configure(f"p{p}", foreground=fg, font=self.fonts["bold"])
            t.tag_bind("link", "<Enter>", lambda e: t.configure(cursor="hand2"))
            t.tag_bind("link", "<Leave>", lambda e: t.configure(cursor="xterm"))
            t.tag_raise("sel")
            t.configure(state="disabled", cursor="xterm", exportselection=True,
                        selectbackground="#bfdbfe", selectforeground="#111827", inactiveselectbackground="#bfdbfe")
            # read-only, but you can select with the mouse and copy (Ctrl+C / right-click)
            t.bind("<Button-1>", lambda e: t.focus_set(), add="+")
            self._bind_copy(t, lambda: self._copy_text(t))
            for seq in ("<Control-a>", "<Control-A>", "<Command-a>"):
                t.bind(seq, lambda e: (t.tag_add("sel", "1.0", "end-1c"), "break")[1])
            self._context_menu(t, [
                ("Copy", lambda: self._copy_text(t)),
                ("Select all", lambda: t.tag_add("sel", "1.0", "end-1c")),
                ("Copy everything", lambda: self._clip(t.get("1.0", "end-1c")))])
            return t

        # ---- copy support ----
        def _clip(self, text: str) -> None:
            if not text:
                return
            self.clipboard_clear()
            self.clipboard_append(text)
            self.update_idletasks()
            n = text.count("\n") + 1
            self.var_status.set(f"Copied {n} line{'s' if n != 1 else ''} to the clipboard.")

        def _copy_text(self, t: tk.Text) -> None:
            try:
                self._clip(t.get("sel.first", "sel.last"))
            except tk.TclError:
                self._clip(t.get("1.0", "end-1c"))   # nothing selected: copy it all

        def _bind_copy(self, widget, fn) -> None:
            for seq in ("<Control-c>", "<Control-C>", "<Command-c>", "<Control-Insert>"):
                widget.bind(seq, lambda e: (fn(), "break")[1])

        def _context_menu(self, widget, items) -> None:
            menu = tk.Menu(widget, tearoff=0)
            for it in items:
                if it is None:
                    menu.add_separator()
                else:
                    menu.add_command(label=it[0], command=it[1])

            def popup(e):
                if isinstance(widget, ttk.Treeview):
                    row = widget.identify_row(e.y)
                    if row and row not in widget.selection():
                        widget.selection_set(row)
                widget.focus_set()
                try:
                    menu.tk_popup(e.x_root, e.y_root)
                finally:
                    menu.grab_release()
            widget.bind("<Button-3>", popup)
            if sys.platform == "darwin":
                widget.bind("<Button-2>", popup)

        def _selected_all(self) -> List[Finding]:
            return [self._row_map[i] for i in self.tree.selection() if i in self._row_map]

        def copy_rows(self, all_rows: bool = False) -> None:
            ids = self.tree.get_children() if all_rows else self.tree.selection()
            if not ids:
                return
            header = "\t".join(c[1] for c in self.COLS)
            lines = ["\t".join(str(v) for v in self.tree.item(i, "values")) for i in ids]
            self._clip("\n".join([header] + lines if (all_rows or len(lines) > 1) else lines))

        def copy_kev_rows(self) -> None:
            ids = self.kev_tree.selection()
            if ids:
                self._clip("\n".join("\t".join(str(v) for v in self.kev_tree.item(i, "values")) for i in ids))

        def _link(self, t: tk.Text, url: str, label: Optional[str] = None):
            tag = f"lnk{self._link_n}"
            self._link_n += 1
            t.insert("end", label or url, ("link", tag))
            t.tag_bind(tag, "<Button-1>", lambda e, u=url: webbrowser.open(u))

        # ---- scanning ----
        def start_scan(self):
            if self.worker and self.worker.is_alive():
                return
            prod = self.var_product.get().strip()
            try:
                months = int(self.var_months.get())
            except (tk.TclError, ValueError):
                months = 3
            opts = ScanOptions(msrc_months=months,
                               windows_product=None if prod in ("", "Auto-detect") else prod)
            self.btn_scan.configure(state="disabled", text="Scanning…")
            self.progress["value"] = 0
            self._clear(self.log_txt)
            self.worker = threading.Thread(target=self._scan_thread, args=(opts,), daemon=True)
            self.worker.start()

        def _scan_thread(self, opts):
            def log(m):
                self.q.put(("log", m))

            def prog(p, m=None):
                self.q.put(("progress", p, m))
            try:
                res = run_scan(opts, log, prog)
                new = update_seen(res)
                log(f"{len(new)} findings are new since the last scan" if not res.extra.get("first_run")
                    else "First scan - saved as the baseline for spotting new issues later")
                try:
                    export_html(res, LATEST_REPORT)
                    export_json(res, LATEST_JSON)
                except OSError:
                    pass
                self.q.put(("done", res))
            except Exception as e:
                self.q.put(("error", f"{e}\n\n{traceback.format_exc()}"))

        def _poll(self):
            try:
                while True:
                    msg = self.q.get_nowait()
                    if msg[0] == "log":
                        self._append(self.log_txt, f"[{dt.datetime.now():%H:%M:%S}] {msg[1]}\n")
                    elif msg[0] == "progress":
                        self.progress["value"] = msg[1]
                        if msg[2]:
                            self.var_status.set(msg[2])
                            self._append(self.log_txt, f"[{dt.datetime.now():%H:%M:%S}] {msg[2]}\n")
                    elif msg[0] == "done":
                        self._on_done(msg[1])
                    elif msg[0] == "error":
                        self.btn_scan.configure(state="normal", text="Scan now")
                        self.var_status.set("Scan failed - see the Log tab.")
                        self._append(self.log_txt, msg[1] + "\n")
                        messagebox.showerror(APP_NAME, "The scan failed:\n\n" + msg[1].split("\n\n")[0])
            except queue.Empty:
                pass
            self.after(100, self._poll)

        def _on_done(self, res: ScanResult):
            self.result = res
            self.btn_scan.configure(state="normal", text="Scan again")
            if IS_WINDOWS and res.extra.get("msrc_products"):
                self.cmb_product.configure(values=["Auto-detect"] + res.extra["msrc_products"])
            sm = summarize(res)
            counts = sm["p"]
            for p in (1, 2, 3, 4):
                self.card_vars[p].set(str(counts[p]))
            self.card_vars["kev"].set(str(sm["kev"]))
            self.card_vars["watch"].set(str(sm["watch"]))
            self.card_vars["ready"].set(str(sm["updates"]))
            self.card_labels["ready"].set(f"Updates to install\n(fixes {sm['ready_issues']} issues)")
            self.card_labels["watch"].set(f"Watch list (no fix yet)\n+ {sm['minor']} minor, hidden")
            self.refresh_findings()
            self.refresh_actions()
            self.refresh_kev()
            self.refresh_system()
            if counts[1]:
                self.nb.select(1)

        # ---- findings ----
        def _filtered(self) -> List[Finding]:
            if not self.result:
                return []
            maxp = {"All priorities": 4, "P1 only": 1, "P1–P2": 2, "P1–P3": 3}.get(self.var_minsev.get(), 4)
            q = self.var_search.get().strip().lower()
            out = []
            for f in self.result.findings:
                if f.priority > maxp:
                    continue
                view = self.var_view.get()
                if view == self.VIEWS[0] and not f.fix_available:
                    continue
                if view == self.VIEWS[1] and f.fix_available:
                    continue
                if f.minor and not self.var_minor.get() and not f.kev:
                    continue
                if self.var_kev_only.get() and not f.kev:
                    continue
                if self.var_new_only.get() and not f.is_new:
                    continue
                if q and q not in " ".join([f.id, f.title, f.package, " ".join(f.cves), " ".join(f.advisories)]).lower():
                    continue
                out.append(f)
            col, rev = self._sort
            keyf = {
                "priority": Finding.sort_key, "epss": lambda f: f.epss or -1, "cvss": lambda f: f.cvss or -1,
                "kev": lambda f: f.kev, "new": lambda f: f.is_new, "severity": lambda f: SEV_RANK[f.severity],
                "id": lambda f: f.id, "package": lambda f: f.package.lower(), "installed": lambda f: f.installed,
                "fixed": lambda f: f.fixed, "ready": lambda f: f.update_ready, "title": lambda f: f.title.lower(),
            }[col]
            return sorted(out, key=keyf, reverse=rev)

        def refresh_findings(self):
            self.tree.delete(*self.tree.get_children())
            self._row_map.clear()
            rows = self._filtered()
            for i, f in enumerate(rows):
                iid = str(i)
                self._row_map[iid] = f
                tags = [f"p{f.priority}"] + ([] if f.fix_available else ["nofix"])
                self.tree.insert("", "end", iid=iid, tags=tags, values=(
                    f.priority_label, "NEW" if f.is_new else "", f.id, f.package, f.installed, f.fixed or "no fix yet", f.update_ready,
                    "YES" if f.kev else "", "" if f.epss is None else f"{f.epss:.0%}" if f.epss >= 0.01 else "<1%",
                    "" if f.cvss is None else f"{f.cvss:.1f}", f.severity, f.title))
            if self.result:
                total = len(self.result.findings)
                self.var_status.set(f"Showing {len(rows)} of {total} findings ({self.var_view.get().lower()}) · "
                                    f"select rows and press Ctrl+C, or right-click, to copy · scanned {self.result.finished}")
            if rows:
                self.tree.selection_set("0")

        def sort_by(self, col):
            cur, rev = self._sort
            self._sort = (col, not rev if col == cur else col in ("epss", "cvss", "kev", "new"))
            self.refresh_findings()

        def _selected(self) -> Optional[Finding]:
            sel = self.tree.selection()
            return self._row_map.get(sel[0]) if sel else None

        def show_detail(self):
            f = self._selected()
            t = self.detail
            self._clear(t)
            if not f:
                return
            t.configure(state="normal")
            t.insert("end", f"{f.priority_label}  ", f"p{f.priority}")
            t.insert("end", f"{f.id}\n", "h")
            if f.title:
                t.insert("end", f.title + "\n")
            if f.kev:
                t.insert("end", "⚠ Known to be exploited in the wild. ", "kev")
                t.insert("end", (f.kev_note or "") + "\n")
            if f.minor:
                t.insert("end", "Minor: your distribution rates this as unimportant (often it doesn't affect how the "
                                "package is built or used). No action needed.\n", "muted")
            elif f.watch:
                t.insert("end", "Watch list: no fix has been released for your system yet. Nothing to install - keep "
                                "updating normally and it will be fixed when a patch arrives. If this package is "
                                "exposed to the internet and you don't need it, consider removing it.\n", "muted")
            if f.first_seen:
                t.insert("end", f"First seen on this computer: {f.first_seen}" + ("  (new)" if f.is_new else "") + "\n", "muted")
            rows = [("Package / product", f.package), ("Installed", f.installed),
                    ("Fixed in", f.fixed or "No fix published yet"), ("Update ready", f.update_ready),
                    ("Severity", f.severity + (f" (CVSS {f.cvss})" if f.cvss is not None else "")
                     + (f" - {f.severity_source}" if f.severity_source else "")),
                    ("Exploit probability (EPSS, 30 days)", "" if f.epss is None else f"{f.epss:.2%}"),
                    ("CVEs", ", ".join(f.cves[:20]) + (" …" if len(f.cves) > 20 else "")),
                    ("Vendor advisories", ", ".join(f.advisories[:10])),
                    ("Affected binaries", ", ".join(f.binaries[:20])), ("Data source", f.source)]
            for k, v in rows:
                if v:
                    t.insert("end", f"{k}: ", "b")
                    t.insert("end", f"{v}\n")
            if f.remediation:
                t.insert("end", "\nRecommended fix\n", "b")
                t.insert("end", f.remediation + "\n", "code" if re.match(r"^(sudo|winget|apt|dnf)", f.remediation) else ())
            links = f.links()
            if links:
                t.insert("end", "\nMore information: ", "b")
                for i, (label, url) in enumerate(links[:10]):
                    if i:
                        t.insert("end", "  ·  ")
                    self._link(t, url, label)
            t.configure(state="disabled")

        def open_primary(self):
            f = self._selected()
            if f and f.links():
                webbrowser.open(f.links()[0][1])

        # ---- actions / kev / system ----
        def refresh_actions(self):
            t = self.actions_txt
            self._clear(t)
            res = self.result
            t.configure(state="normal")
            if not res.actions:
                t.insert("end", "Nothing to do - no outstanding security updates were found. 🎉\n", "h")
            for i, a in enumerate(res.actions, 1):
                t.insert("end", f"{i}. ", "h")
                t.insert("end", f"[{PRIORITY_LABELS[a.priority]}] ", f"p{a.priority}")
                t.insert("end", a.title + "\n", "h")
                if a.detail:
                    t.insert("end", a.detail + "\n")
                if a.commands:
                    t.insert("end", "\n".join(a.commands) + "\n", "code")
                for l in a.links:
                    self._link(t, l)
                    t.insert("end", "\n")
            if res.notes:
                t.insert("end", "\nNotes\n", "h")
                for n in res.notes:
                    t.insert("end", f"• {n}\n", "muted")
            t.insert("end", "\nPatchWatch never changes your system - review each command before running it.\n", "muted")
            t.configure(state="disabled")

        def refresh_kev(self):
            if not hasattr(self, "kev_tree"):
                return
            self.kev_tree.delete(*self.kev_tree.get_children())
            if not self.result:
                return
            for i, a in enumerate(self.result.advisories):
                if self.var_relevant.get() and not a["status"]:
                    continue
                tag = "you" if a["status"] == "AFFECTS YOU" else ("rel" if a["status"] else "")
                self.kev_tree.insert("", "end", iid=str(i), tags=(tag,), values=(
                    a["date"], a["status"], a["cve"], a["vendor"], a["product"], a["name"], a["due"],
                    "Yes" if a["ransomware"] == "Known" else ""))

        def open_kev(self):
            sel = self.kev_tree.selection()
            if not sel:
                return
            a = self.result.advisories[int(sel[0])]
            messagebox.showinfo(a["cve"], f"{a['name']}\n\n{a['description']}\n\nRequired action: {a['action']}\n\n"
                                          f"Opening the NVD page for more detail.")
            webbrowser.open(f"https://nvd.nist.gov/vuln/detail/{a['cve']}")

        def _fill_system_preview(self):
            t = self.sys_txt
            self._clear(t)
            t.configure(state="normal")
            t.insert("end", "This computer\n", "h")
            t.insert("end", f"{platform_label()}\nPython {platform.python_version()} · {platform.machine()}\n\n")
            t.insert("end", "Data sources\n", "h")
            for label, url in [("OSV.dev (Debian, Ubuntu, Alpine advisories)", "https://osv.dev"),
                               ("Microsoft Security Response Center", "https://msrc.microsoft.com/update-guide"),
                               ("CISA Known Exploited Vulnerabilities", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
                               ("FIRST EPSS exploit prediction", "https://www.first.org/epss/")]:
                t.insert("end", "• ")
                self._link(t, url, label)
                t.insert("end", "\n")
            t.insert("end", f"\nData folder: {DATA_DIR}\n(delete its 'cache' subfolder to force fresh downloads)\n"
                            f"Background log: {LOG_FILE}\n", "muted")
            t.configure(state="disabled")

        def refresh_system(self):
            t = self.sys_txt
            self._clear(t)
            t.configure(state="normal")
            t.insert("end", "System\n", "h")
            for k, v in self.result.system.items():
                t.insert("end", f"{k}: ", "b")
                t.insert("end", f"{v}\n")
            t.insert("end", f"\nScan started {self.result.started}, finished {self.result.finished}\n", "muted")
            t.configure(state="disabled")

        # ---- background checks ----
        def open_background(self):
            w = tk.Toplevel(self)
            w.title("Background checks")
            w.configure(bg=BG)
            w.transient(self)
            w.resizable(False, False)
            fr = ttk.Frame(w, padding=18)
            fr.pack(fill="both", expand=True)
            ttk.Label(fr, text="Check this computer automatically", font=self.fonts["h"]).pack(anchor="w")
            where = "Windows Task Scheduler" if IS_WINDOWS else "a systemd user timer (or cron)"
            ttk.Label(fr, wraplength=500, justify="left", text=(
                f"{APP_NAME} will run quietly on a schedule using {where}, even when this window is closed, "
                "and show a desktop notification when a new issue appears. Each check also saves a report "
                "you can open below.")).pack(anchor="w", pady=(4, 12))
            status = tk.StringVar(value="Checking status…")
            ttk.Label(fr, textvariable=status, wraplength=500, justify="left",
                      font=self.fonts["bold"]).pack(anchor="w", pady=(0, 12))
            s = load_settings()
            grid = ttk.Frame(fr)
            grid.pack(fill="x")
            ttk.Label(grid, text="Check every").grid(row=0, column=0, sticky="w", pady=3)
            hours = tk.IntVar(value=int(s.get("interval_hours", 6)))
            hf = ttk.Frame(grid)
            hf.grid(row=0, column=1, sticky="w", padx=6)
            ttk.Spinbox(hf, from_=1, to=48, width=5, textvariable=hours).pack(side="left")
            ttk.Label(hf, text=" hours").pack(side="left")
            ttk.Label(grid, text="Notify me about").grid(row=1, column=0, sticky="w", pady=3)
            level = tk.StringVar(value=NOTIFY_LEVELS.get(int(s.get("notify_level", 2)), NOTIFY_LEVELS[2]))
            ttk.Combobox(grid, textvariable=level, values=list(NOTIFY_LEVELS.values()), state="readonly",
                         width=30).grid(row=1, column=1, sticky="w", padx=6)

            def refresh():
                status.set("Status: " + schedule_status())

            def save_level():
                st = load_settings()
                st["notify_level"] = next(k for k, v in NOTIFY_LEVELS.items() if v == level.get())
                save_settings(st)

            def turn_on():
                save_level()
                try:
                    h = int(hours.get())
                except (tk.TclError, ValueError):
                    h = 6
                ok, msg = install_schedule(h)
                (messagebox.showinfo if ok else messagebox.showerror)(APP_NAME, msg, parent=w)
                refresh()

            def turn_off():
                ok, msg = uninstall_schedule()
                (messagebox.showinfo if ok else messagebox.showerror)(APP_NAME, msg, parent=w)
                refresh()

            def run_now():
                save_level()
                start_check_detached()
                status.set("A check is running in the background - you'll get a notification if anything new turns up.")

            def test():
                if not notify(f"{APP_NAME} test", "Notifications are working."):
                    messagebox.showwarning(APP_NAME, "Couldn't show a notification. On Linux, install "
                                           "'libnotify-bin' (notify-send).", parent=w)

            def latest():
                if os.path.exists(LATEST_REPORT):
                    open_path(LATEST_REPORT)
                else:
                    messagebox.showinfo(APP_NAME, "No report yet - run a scan first.", parent=w)

            b1 = ttk.Frame(fr)
            b1.pack(fill="x", pady=(16, 6))
            ttk.Button(b1, text="Turn on / update", style="Accent.TButton", command=turn_on).pack(side="left")
            ttk.Button(b1, text="Turn off", command=turn_off).pack(side="left", padx=6)
            b2 = ttk.Frame(fr)
            b2.pack(fill="x")
            ttk.Button(b2, text="Run a check now", command=run_now).pack(side="left")
            ttk.Button(b2, text="Test notification", command=test).pack(side="left", padx=6)
            ttk.Button(b2, text="Open latest report", command=latest).pack(side="left")
            ttk.Button(b2, text="Open log", command=lambda: open_path(LOG_FILE) if os.path.exists(LOG_FILE)
                       else None).pack(side="left", padx=6)
            ttk.Button(fr, text="Close", command=w.destroy).pack(anchor="e", pady=(14, 0))
            w.after(50, refresh)

        # ---- helpers ----
        def _clear(self, t):
            t.configure(state="normal")
            t.delete("1.0", "end")
            t.configure(state="disabled")

        def _append(self, t, s):
            t.configure(state="normal")
            t.insert("end", s)
            t.see("end")
            t.configure(state="disabled")

        def copy_commands(self):
            if not self.result or not self.result.actions:
                messagebox.showinfo(APP_NAME, "Run a scan first.")
                return
            lines = []
            for a in self.result.actions:
                if a.commands:
                    lines.append(f"# [{PRIORITY_LABELS[a.priority]}] {a.title}")
                    lines.extend(a.commands)
                    lines.append("")
            self.clipboard_clear()
            self.clipboard_append("\n".join(lines))
            self.var_status.set("Fix commands copied to the clipboard.")

        def export(self):
            if not self.result:
                messagebox.showinfo(APP_NAME, "Run a scan first.")
                return
            host = re.sub(r"[^A-Za-z0-9_-]", "", self.result.system.get("Hostname") or self.result.system.get("Computer") or "host")
            path = filedialog.asksaveasfilename(
                title="Export report", defaultextension=".html",
                initialfile=f"patchwatch-{host}-{dt.date.today()}.html",
                filetypes=[("HTML report", "*.html"), ("CSV spreadsheet", "*.csv"), ("JSON", "*.json")])
            if not path:
                return
            try:
                export_any(self.result, path)
                self.var_status.set(f"Report saved to {path}")
                if path.lower().endswith(".html"):
                    webbrowser.open("file://" + os.path.abspath(path))
            except OSError as e:
                messagebox.showerror(APP_NAME, f"Could not save: {e}")


# =============================================================================
# CLI
# =============================================================================
def cli(args) -> int:
    def log(m):
        if args.verbose:
            print(f"  · {m}", file=sys.stderr)

    last = [-1]

    def prog(p, m=None):
        if m and int(p) != last[0]:
            last[0] = int(p)
            print(f"[{p:5.1f}%] {m}", file=sys.stderr)

    res = run_scan(ScanOptions(msrc_months=args.months, windows_product=args.product), log, prog)
    for path in (args.json, args.csv, args.html):
        if path:
            export_any(res, path)
            print(f"Report written to {path}", file=sys.stderr)
    print(f"\n{APP_NAME} report - {res.system.get('Operating system', '')}")
    for k, v in res.system.items():
        print(f"  {k}: {v}")
    for n in res.notes:
        print(f"  NOTE: {n}")
    print("\nRecommended actions")
    for i, a in enumerate(res.actions, 1):
        print(f"  {i}. [{PRIORITY_LABELS[a.priority]}] {a.title}")
        if a.detail:
            print(f"     {a.detail}")
        for c in a.commands:
            print(f"       $ {c}")
    sm = summarize(res)
    print(f"\nSummary: {sm['updates']} updates to install (fixing {sm['ready_issues']} issues) | "
          + ", ".join(f"{PRIORITY_LABELS[p]}: {n}" for p, n in sm["p"].items())
          + f" | watch list (no fix yet): {sm['watch']} | minor (hidden): {sm['minor']}")
    fixable = [f for f in res.findings if (f.fix_available and not f.minor) or f.kev or args.all]
    print(f"\nFindings ({len(fixable)} shown of {len(res.findings)}; --all to include the watch list and minor items)")
    for f in fixable[: args.limit]:
        flag = " [EXPLOITED]" if f.kev else ""
        epss = "" if f.epss is None else f" EPSS {f.epss:.0%}"
        print(f"  {f.priority_label:<10} {f.id:<18} {f.package[:28]:<28} {f.installed[:18]:<18} -> "
              f"{(f.fixed or 'no fix')[:24]:<24} {f.severity}{epss}{flag}")
    if len(fixable) > args.limit:
        print(f"  … {len(fixable) - args.limit} more (use --limit or export a report)")
    return 1 if any(f.priority == 1 and f.fix_available for f in res.findings) else 0


def main() -> int:
    ap = argparse.ArgumentParser(description=f"{APP_NAME}: check this Linux or Windows machine for known "
                                             "vulnerabilities and get patch recommendations.")
    ap.add_argument("--cli", action="store_true", help="run without the GUI and print a report")
    ap.add_argument("--json", metavar="FILE", help="write a JSON report (implies --cli)")
    ap.add_argument("--csv", metavar="FILE", help="write a CSV report (implies --cli)")
    ap.add_argument("--html", metavar="FILE", help="write an HTML report (implies --cli)")
    ap.add_argument("--months", type=int, default=3, help="Windows: Patch Tuesday releases to check (default 3)")
    ap.add_argument("--product", help="Windows: override the MSRC product name")
    ap.add_argument("--limit", type=int, default=60, help="CLI: max findings to print")
    ap.add_argument("--all", action="store_true", help="CLI: include the watch list (no fix yet) and minor items")
    ap.add_argument("-v", "--verbose", action="store_true")
    bg = ap.add_argument_group("background checks")
    bg.add_argument("--check", action="store_true",
                    help="run one quiet check, save the latest report and notify about NEW issues (used by the schedule)")
    bg.add_argument("--install-schedule", type=int, nargs="?", const=6, metavar="HOURS",
                    help="run --check automatically every HOURS hours (default 6) and at start-up")
    bg.add_argument("--uninstall-schedule", action="store_true", help="turn background checks off")
    bg.add_argument("--schedule-status", action="store_true", help="show whether background checks are on")
    bg.add_argument("--notify-level", type=int, choices=[1, 2, 3, 4],
                    help="notify for new issues up to this priority (1=urgent only, default 2)")
    bg.add_argument("--test-notification", action="store_true", help="show a test desktop notification")
    args = ap.parse_args()
    if args.notify_level:
        st = load_settings()
        st["notify_level"] = args.notify_level
        save_settings(st)
        print(f"Notifications: {NOTIFY_LEVELS[args.notify_level]}")
    if args.install_schedule is not None:
        ok, msg = install_schedule(args.install_schedule)
        print(msg)
        return 0 if ok else 1
    if args.uninstall_schedule:
        ok, msg = uninstall_schedule()
        print(msg)
        return 0 if ok else 1
    if args.schedule_status:
        print(schedule_status())
        return 0
    if args.test_notification:
        ok = notify(f"{APP_NAME} test", "Notifications are working.")
        print("Notification sent." if ok else "Could not show a notification (Linux: install libnotify-bin).")
        return 0 if ok else 1
    if args.check:
        return background_check(echo=args.verbose)
    if args.notify_level:
        return 0
    if args.cli or args.json or args.csv or args.html:
        return cli(args)
    if tk is None:
        print("Tkinter isn't available (e.g. install 'python3-tk'). Falling back to --cli.\n", file=sys.stderr)
        return cli(args)
    if IS_WINDOWS:
        try:
            import ctypes
            ctypes.windll.shcore.SetProcessDpiAwareness(1)
        except Exception:
            pass
    try:
        app = App()
    except tk.TclError as e:
        print(f"Cannot open a window ({e}). Use --cli on headless systems.", file=sys.stderr)
        return 2
    app.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
