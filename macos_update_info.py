#!/usr/bin/env python3
"""
macos_update_info.py
────────────────────
Displays three things about your macOS system:
  1. Available update name(s) and download size
  2. Apple Silicon firmware / hardware info
  3. CVEs patched in the current macOS version  (sourced from SOFA · MacAdmins)

Then exports everything to a styled HTML report inside a new folder:
  ./macos_update_report/report.html

Usage:
    python3 macos_update_info.py
    python3 macos_update_info.py --no-color   # plain terminal output
    python3 macos_update_info.py --json        # JSON to stdout (no HTML)
    python3 macos_update_info.py --out ~/Desktop/my_report  # custom output dir

Requirements: Python 3.9+, no third-party packages.
SOFA feed : https://sofa.macadmins.io/v1/macos_data_feed.json
"""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

# ── ANSI colors ───────────────────────────────────────────────────────────────
BOLD   = "\033[1m"
CYAN   = "\033[36m"
GREEN  = "\033[32m"
YELLOW = "\033[33m"
RED    = "\033[31m"
DIM    = "\033[2m"
RESET  = "\033[0m"

USE_COLOR = True

def c(code, text):
    return f"{code}{text}{RESET}" if USE_COLOR else str(text)

def hdr(title):
    bar = "─" * 64
    print(f"\n{c(BOLD+CYAN, bar)}")
    print(c(BOLD+CYAN, f"  {title}"))
    print(c(BOLD+CYAN, bar))


# ── Shell helper ──────────────────────────────────────────────────────────────
def run(cmd, timeout=90):
    try:
        r = subprocess.run(
            cmd, shell=True, capture_output=True, text=True, timeout=timeout
        )
        return r.stdout.strip(), r.returncode
    except subprocess.TimeoutExpired:
        return "", 1


# ──────────────────────────────────────────────────────────────────────────────
# 1 · Current macOS version
# ──────────────────────────────────────────────────────────────────────────────
def get_macos_version() -> dict:
    out, _ = run("sw_vers")
    info = {}
    for line in out.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            info[k.strip()] = v.strip()
    return info


# ──────────────────────────────────────────────────────────────────────────────
# 2 · Available software updates
# ──────────────────────────────────────────────────────────────────────────────
def get_available_updates() -> tuple[list, str]:
    print(c(DIM, "\n  Querying softwareupdate --list (may take ~30 s)…"))
    out, _ = run("softwareupdate --list 2>&1", timeout=120)

    updates, current = [], None

    for line in out.splitlines():
        if m := re.match(r"\s*\*\s+Label:\s+(.+)", line):
            if current:
                updates.append(current)
            current = {
                "label": m.group(1).strip(),
                "title": None, "version": None,
                "size_mb": None, "size_display": None,
                "recommended": False, "restart": False,
            }
            continue
        if not current:
            continue
        if m := re.search(r"Title:\s*([^,]+)", line):
            current["title"] = m.group(1).strip()
        if m := re.search(r"Version:\s*([^,]+)", line):
            current["version"] = m.group(1).strip()
        if m := re.search(r"Size:\s*(\d+(?:\.\d+)?)\s*([KMGkmg]i?[Bb]?)?", line):
            raw  = float(m.group(1))
            unit = (m.group(2) or "KB").upper().replace("IB", "").replace("B", "")
            mb   = raw * {"K": 1/1024, "M": 1, "G": 1024}.get(unit[0], 1/1024)
            current["size_mb"]      = mb
            current["size_display"] = f"{mb/1024:.2f} GB" if mb >= 1024 else f"{mb:.0f} MB"
        if "recommended" in line.lower():
            current["recommended"] = True
        if "restart" in line.lower():
            current["restart"] = True

    if current:
        updates.append(current)
    return updates, out


# ──────────────────────────────────────────────────────────────────────────────
# 3 · Firmware / hardware
# ──────────────────────────────────────────────────────────────────────────────
def get_firmware_info() -> dict:
    info = {}

    arch, _              = run("uname -m")
    info["arch"]         = arch
    info["is_as"]        = (arch == "arm64")

    chip, _ = run(
        "system_profiler SPHardwareDataType 2>/dev/null "
        "| grep -E 'Chip|Processor Name' | head -1"
    )
    info["chip"] = chip.split(":", 1)[-1].strip() if ":" in chip else chip

    fw, _ = run(
        "system_profiler SPHardwareDataType 2>/dev/null "
        "| grep -E 'Boot ROM|Firmware Version'"
    )
    info["firmware_lines"] = [l.strip() for l in fw.splitlines() if l.strip()]

    bridge, _ = run("system_profiler SPiBridgeDataType 2>/dev/null")
    info["bridge_raw"]    = bridge
    bridge_fields = {}
    for line in bridge.splitlines():
        if ":" in line and not line.strip().endswith(":"):
            k, v = line.split(":", 1)
            k, v = k.strip(), v.strip()
            if k and v:
                bridge_fields[k] = v
    info["bridge_fields"] = bridge_fields

    ioreg, _ = run(
        "ioreg -l -p IODeviceTree "
        "| grep -E 'firmware-version|chip-id|board-id|model' | head -15"
    )
    clean = []
    for line in ioreg.splitlines():
        line = re.sub(r"^[|+ ]+", "", line.strip())
        line = re.sub(
            r"<([0-9a-fA-F ]+)>",
            lambda m: _hex_str(m.group(1)),
            line
        )
        if line:
            clean.append(line)
    info["ioreg_lines"] = clean

    return info


def _hex_str(hex_body: str) -> str:
    try:
        raw = bytes.fromhex(hex_body.replace(" ", ""))
        decoded = raw.rstrip(b"\x00").decode("ascii")
        if all(32 <= ord(ch) < 127 for ch in decoded):
            return f'"{decoded}"'
    except Exception:
        pass
    return f"<{hex_body}>"


# ──────────────────────────────────────────────────────────────────────────────
# 4 · SOFA CVE feed  (https://sofa.macadmins.io)
# ──────────────────────────────────────────────────────────────────────────────
# Tried in order until one succeeds.
SOFA_URLS = [
    "https://sofa.macadmins.io/v1/macos_data_feed.json",
    "https://sofa.macadmins.io/v2/macos_data_feed.json",
    "https://raw.githubusercontent.com/macadmins/sofa/main/v1/macos_data_feed.json",
]


def _curl_json(url: str, timeout: int = 20) -> tuple[dict | None, str]:
    """Fetch a JSON URL with curl. Returns (parsed_dict | None, status_message)."""
    out, code = run(
        f"curl -sL --max-time {timeout} "
        f"--write-out '\\n__STATUS__:%{{http_code}}' "
        f"-- {url!r}"
    )
    body, http_status = out, None
    if "__STATUS__:" in out:
        body, st = out.rsplit("__STATUS__:", 1)
        body = body.strip()
        try:
            http_status = int(st.strip())
        except ValueError:
            pass

    if code == 0 and http_status == 200 and body:
        try:
            return json.loads(body), "HTTP 200 OK"
        except json.JSONDecodeError:
            return None, "HTTP 200 but body is not JSON"

    if http_status:
        return None, f"HTTP {http_status}"
    curl_errors = {6: "DNS failure", 7: "Connection refused",
                   28: "Timed out", 35: "SSL error", 56: "Network error", 60: "SSL cert error"}
    return None, curl_errors.get(code, f"curl error {code}")


def _osascript_json(url: str) -> tuple[dict | None, str]:
    """
    Fetch JSON using macOS URLSession via osascript (JXA).
    Uses Apple's native network stack — bypasses Cloudflare TLS fingerprinting
    that blocks curl and Python urllib.
    """
    # Inline JXA: synchronous NSData fetch, returns raw string to stdout
    script = (
        "ObjC.import('Foundation');"
        f"var url=$.NSURL.URLWithString('{url}');"
        "var data=$.NSData.dataWithContentsOfURL(url);"
        "var s=$.NSString.alloc.initWithDataEncoding(data,$.NSUTF8StringEncoding);"
        "s.js"
    )
    out, code = run(f"osascript -l JavaScript -e {script!r}", timeout=30)
    if code != 0 or not out:
        return None, f"osascript failed (exit {code})"
    try:
        return json.loads(out), "osascript/URLSession OK"
    except json.JSONDecodeError:
        return None, "osascript returned non-JSON"


def get_sofa_cve_data(
    current_version: str,
    pending_updates: list[tuple[str, str]] | None = None,
    local_file: str | None = None,
) -> dict:
    """
    pending_updates: list of (version_string, display_name) for updates not yet installed.
    """
    pending_updates = pending_updates or []
    """
    Returns a dict with:
      found         bool
      release_name  str
      release_date  str
      security_url  str
      total_cves    int
      active_exploits list[str]
      cves          list[{id, url, description, cvss, exploited}]
      error         str | None
    """
    empty = {
        "found": False, "release_name": "", "release_date": "",
        "security_url": "", "total_cves": 0,
        "active_exploits": [], "cves": [], "unpatched": [], "error": None,
    }

    # ── Local file override ───────────────────────────────────────────────────
    if local_file:
        try:
            feed = json.loads(Path(local_file).read_text())
        except Exception as exc:
            empty["error"] = f"Could not read local file: {exc}"
            return empty
    else:
        # ── Try each URL in turn ──────────────────────────────────────────────
        feed = None
        last_reason = "no URLs configured"
        for url in SOFA_URLS:
            print(c(DIM, f"  Trying SOFA feed: {url} …"))
            feed, reason = _curl_json(url)
            if feed is not None:
                break
            last_reason = f"{url}  →  {reason}"

        # ── Final fallback: macOS URLSession via osascript (bypasses Cloudflare) ─
        if feed is None:
            print(c(DIM, "  curl blocked — trying native macOS URLSession via osascript…"))
            for url in SOFA_URLS:
                feed, reason = _osascript_json(url)
                if feed is not None:
                    break
                last_reason = f"{url}  →  {reason} (osascript)"

        if feed is None:
            empty["error"] = (
                f"All SOFA fetch methods failed. Last error: {last_reason}\n\n"
                f"  To use a local copy instead:\n"
                f"    1. Open https://sofa.macadmins.io/v1/macos_data_feed.json in your browser\n"
                f"       and save the page as /tmp/sofa.json\n"
                f"    2. python3 macos_update_info.py --sofa-file /tmp/sofa.json"
            )
            return empty

    os_versions = feed.get("OSVersions", [])

    def _parse_release(version: str) -> dict | None:
        """Return a CVE data dict for a specific ProductVersion, or None if not found."""
        for os_entry in os_versions:
            releases = os_entry.get("SecurityReleases", [])
            latest   = os_entry.get("Latest", {})
            candidates = releases[:]
            if latest and latest not in releases:
                candidates.insert(0, latest)

            for rel in candidates:
                if rel.get("ProductVersion", "") != version:
                    continue

                raw_cves        = rel.get("CVEs", {}) or {}
                active_exploits = rel.get("ActiveExploits", []) or []

                cve_list = []
                for cve_id, meta in raw_cves.items():
                    if isinstance(meta, dict):
                        cve_list.append({
                            "id":          cve_id,
                            "url":         meta.get("cveUrl", ""),
                            "description": meta.get("description", ""),
                            "cvss":        meta.get("cvssScore"),
                            "exploited":   cve_id in active_exploits,
                        })
                    else:
                        cve_list.append({
                            "id": cve_id, "url": "", "description": "",
                            "cvss": None, "exploited": cve_id in active_exploits,
                        })

                cve_list.sort(key=lambda x: (not x["exploited"], x["id"]))

                return {
                    "found":           True,
                    "release_name":    rel.get("UpdateName", f"macOS {version}"),
                    "release_date":    rel.get("ReleaseDate", ""),
                    "security_url":    rel.get("SecurityInfo", ""),
                    "total_cves":      rel.get("UniqueCVEsWithFixes", len(cve_list)),
                    "active_exploits": active_exploits,
                    "cves":            cve_list,
                    "unpatched":       [],   # filled in below for the current version
                    "error":           None,
                }
        return None

    # ── Current version ───────────────────────────────────────────────────────
    result = _parse_release(current_version)

    if result is None:
        latest_versions = [
            f"{oe.get('OSVersion','')} {oe.get('Latest',{}).get('ProductVersion','')}"
            for oe in os_versions if oe.get("Latest", {}).get("ProductVersion")
        ]
        empty["error"] = (
            f"Version {current_version} not found in SOFA feed. "
            f"Latest available: {', '.join(latest_versions[:4])}"
        )
        return empty

    # ── Unpatched CVEs: look up each pending update version ───────────────────
    unpatched = []
    for upd_version, upd_name in pending_updates:
        upd_data = _parse_release(upd_version)
        if upd_data:
            unpatched.append({
                "update_name":    upd_name,
                "update_version": upd_version,
                "release_date":   upd_data["release_date"],
                "security_url":   upd_data["security_url"],
                "total_cves":     upd_data["total_cves"],
                "active_exploits": upd_data["active_exploits"],
                "cves":           upd_data["cves"],
            })

    result["unpatched"] = unpatched
    return result


# ──────────────────────────────────────────────────────────────────────────────
# Terminal report
# ──────────────────────────────────────────────────────────────────────────────
def print_terminal_report(ver_info, updates, raw_out, fw, sofa):
    product = ver_info.get("ProductName", "macOS")
    version = ver_info.get("ProductVersion", "Unknown")
    build   = ver_info.get("BuildVersion", "Unknown")

    print(f"\n{c(BOLD, '═' * 64)}")
    print(c(BOLD, "  🍎  macOS Update Intelligence Report"))
    print(c(BOLD, '═' * 64))
    print(c(DIM, f"  Generated : {datetime.now().strftime('%Y-%m-%d  %H:%M:%S')}"))
    print(c(DIM,  "  CVE data  : SOFA · macadmins.io"))

    # ── Version ───────────────────────────────────────────────────────────────
    hdr("① Current macOS Version")
    print(f"  {c(GREEN+BOLD, product+' '+version)}  {c(DIM, '(Build '+build+')')}")

    # ── Updates ───────────────────────────────────────────────────────────────
    hdr("② Available Software Updates")
    if not updates:
        msg = re.search(r"No new|No updates|up to date", raw_out, re.IGNORECASE)
        if msg:
            print(f"  {c(GREEN, '✓  Your system is up to date.')}")
        else:
            print(f"  {c(YELLOW, '⚠  Could not retrieve update list.')}")
            print(f"     Run:  {c(CYAN, 'softwareupdate --list')}")
    else:
        for u in updates:
            name  = (u.get("title") or u.get("label", "—"))
            ver_s = u.get("version") or ""
            size  = u.get("size_display") or c(DIM, "(size unknown)")
            print(f"\n  {c(BOLD+GREEN, '▸ '+name+(' '+ver_s if ver_s else ''))}")
            print(f"    Label  : {c(DIM, u.get('label','—'))}")
            print(f"    Size   : {c(CYAN+BOLD, size)}")
            flags = []
            if u["recommended"]: flags.append(c(YELLOW, "Recommended"))
            if u["restart"]:     flags.append(c(RED,    "Restart Required"))
            if flags: print(f"    Flags  : {', '.join(flags)}")

    # ── Firmware ──────────────────────────────────────────────────────────────
    hdr("③ Firmware & Hardware (Apple Silicon)")
    arch_s = c(CYAN, "Apple Silicon (arm64)") if fw["is_as"] else c(YELLOW, "Intel x86_64")
    print(f"  Architecture : {arch_s}")
    if fw["chip"]:
        print(f"  Chip         : {c(GREEN, fw['chip'])}")
    for line in fw["firmware_lines"]:
        print(f"  {line}")
    if fw["bridge_fields"]:
        print(f"\n  {c(BOLD, 'Bridge / Secure Enclave Controller:')}")
        for k, v in fw["bridge_fields"].items():
            print(f"    {c(DIM, k+':')}  {v}")
    elif fw["ioreg_lines"]:
        print(f"\n  {c(BOLD, 'IORegistry Firmware Entries:')}")
        for line in fw["ioreg_lines"][:12]:
            print(f"    {c(DIM, line)}")

    # ── CVEs ──────────────────────────────────────────────────────────────────
    hdr("④ Patched Vulnerabilities (SOFA / MacAdmins)")

    if sofa["error"] and not sofa["found"]:
        print(f"  {c(YELLOW, '⚠  ' + sofa['error'])}")
    elif not sofa["found"]:
        print(f"  {c(YELLOW, '⚠  No data found for '+version)}")
    else:
        print(f"  Release : {c(GREEN, sofa['release_name'])}  ({sofa['release_date']})")
        if sofa["security_url"]:
            print(f"  Details : {c(DIM, sofa['security_url'])}")
        total    = sofa["total_cves"]
        exploited = len(sofa["active_exploits"])
        print(f"\n  {c(RED+BOLD, f'⚠  {total} CVE(s) patched')}  ", end="")
        if exploited:
            print(c(RED, f"({exploited} actively exploited 🔴)"))
        else:
            print(c(GREEN, "(none actively exploited ✓)"))
        print()

        for entry in sofa["cves"]:
            badge = c(RED, " [EXPLOITED]") if entry["exploited"] else ""
            cvss  = f"  CVSS {entry['cvss']}" if entry["cvss"] else ""
            print(f"  {c(BOLD, entry['id'])}{badge}{c(DIM, cvss)}")
            if entry["description"]:
                # Wrap at 70 chars
                desc = entry["description"]
                if len(desc) > 80:
                    desc = desc[:77] + "…"
                print(f"    {c(DIM, desc)}")

    # ── Unpatched CVEs (fixed in pending updates) ─────────────────────────────
    if sofa.get("unpatched"):
        for upd in sofa["unpatched"]:
            hdr(f"⑤ Unpatched Vulnerabilities → Fixed in {upd['update_name']}")
            total     = upd["total_cves"]
            exploited = len(upd["active_exploits"])
            print(f"  Released : {upd['release_date']}")
            if upd["security_url"]:
                print(f"  Details  : {c(DIM, upd['security_url'])}")
            print(f"\n  {c(RED+BOLD, f'🔓  {total} CVE(s) currently unpatched on your system')}  ", end="")
            if exploited:
                print(c(RED, f"({exploited} actively exploited 🔴)"))
            else:
                print(c(GREEN, "(none actively exploited ✓)"))
            print()

            for entry in upd["cves"]:
                badge = c(RED, " [EXPLOITED]") if entry["exploited"] else ""
                cvss  = f"  CVSS {entry['cvss']}" if entry["cvss"] else ""
                print(f"  {c(BOLD, entry['id'])}{badge}{c(DIM, cvss)}")
                if entry["description"]:
                    desc = entry["description"]
                    if len(desc) > 80:
                        desc = desc[:77] + "…"
                    print(f"    {c(DIM, desc)}")

    print(f"\n{c(BOLD, '═' * 64)}\n")


# ──────────────────────────────────────────────────────────────────────────────
# HTML report
# ──────────────────────────────────────────────────────────────────────────────
def _e(text: str) -> str:
    """HTML-escape a string."""
    return (
        str(text)
        .replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
    )


def _build_unpatched_section(upd: dict) -> str:
    """Build an HTML <section> for one pending update's unpatched CVEs."""
    total     = upd["total_cves"]
    exploited = len(upd["active_exploits"])

    exploit_badge = (
        f'<span class="tag red">{exploited} Actively Exploited 🔴</span>'
        if exploited else
        '<span class="tag green">None Actively Exploited ✓</span>'
    )

    if not upd["cves"]:
        cve_table = '<p class="muted">No CVE details available for this release.</p>'
    else:
        uid = re.sub(r"[^a-zA-Z0-9]", "_", upd["update_version"])
        rows = ""
        for entry in upd["cves"]:
            exploit_cell = (
                '<span class="tag red">🔴 YES</span>'
                if entry["exploited"] else
                '<span class="tag green">No</span>'
            )
            cve_link = (
                f'<a href="{_e(entry["url"])}" target="_blank">{_e(entry["id"])}</a>'
                if entry["url"] else _e(entry["id"])
            )
            cvss = _e(str(entry["cvss"])) if entry["cvss"] is not None else "—"
            desc = _e(entry["description"]) if entry["description"] else "—"
            row_class = ' class="exploited-row"' if entry["exploited"] else ""
            rows += f"""
            <tr{row_class}>
              <td class="mono">{cve_link}</td>
              <td>{exploit_cell}</td>
              <td>{cvss}</td>
              <td class="desc">{desc}</td>
            </tr>"""

        cve_table = f"""
        <div style="overflow-x:auto">
        <table id="unpatched_{uid}">
          <thead>
            <tr>
              <th>CVE ID</th><th>Exploited</th><th>CVSS</th><th>Description</th>
            </tr>
          </thead>
          <tbody>{rows}</tbody>
        </table>
        </div>"""

    return f"""
<section>
  <h2 style="color:var(--red)">⑤ Unpatched on Your System → Fixed in {_e(upd['update_name'])}</h2>
  <p>
    Released {_e(upd['release_date'])}
    {'&nbsp;·&nbsp;<a href="' + _e(upd['security_url']) + '" target="_blank">Apple security notes</a>' if upd.get('security_url') else ''}
    &nbsp;&nbsp;
    <span class="tag red" style="font-size:.9rem">🔓 {total} CVE(s) unpatched</span>
    &nbsp;{exploit_badge}
  </p>
  <br>
  {cve_table}
</section>"""


def build_html(ver_info, updates, fw, sofa) -> str:
    product = ver_info.get("ProductName", "macOS")
    version = ver_info.get("ProductVersion", "—")
    build   = ver_info.get("BuildVersion", "—")
    now     = datetime.now().strftime("%B %d, %Y at %H:%M")

    total_cves    = sofa.get("total_cves", 0) if sofa.get("found") else "—"
    exploited_cnt = len(sofa.get("active_exploits", [])) if sofa.get("found") else 0
    update_count  = len(updates)

    # ── Summary cards ─────────────────────────────────────────────────────────
    update_card = ""
    if not updates:
        update_card = '<div class="badge green">Up to date</div>'
    else:
        for u in updates:
            name = u.get("title") or u.get("label", "—")
            size = u.get("size_display", "—")
            update_card += f'<div class="badge yellow">{_e(name)} · {_e(size)}</div>'

    exploit_badge = (
        f'<span class="tag red">{exploited_cnt} Actively Exploited</span>'
        if exploited_cnt else
        '<span class="tag green">None Actively Exploited</span>'
    )

    # ── Updates table ─────────────────────────────────────────────────────────
    if not updates:
        updates_html = '<p class="muted">Your system is up to date — no pending updates.</p>'
    else:
        rows = ""
        for u in updates:
            flags = []
            if u["recommended"]: flags.append('<span class="tag yellow">Recommended</span>')
            if u["restart"]:     flags.append('<span class="tag red">Restart Required</span>')
            rows += f"""
            <tr>
              <td><strong>{_e(u.get('title') or u.get('label','—'))}</strong></td>
              <td>{_e(u.get('version') or '—')}</td>
              <td>{_e(u.get('size_display') or '—')}</td>
              <td>{'  '.join(flags) or '—'}</td>
            </tr>"""
        updates_html = f"""
        <table>
          <thead><tr>
            <th>Name</th><th>Version</th><th>Size</th><th>Flags</th>
          </tr></thead>
          <tbody>{rows}</tbody>
        </table>"""

    # ── Firmware table ────────────────────────────────────────────────────────
    fw_rows = ""
    arch_label = "Apple Silicon (arm64)" if fw["is_as"] else "Intel (x86_64)"
    fw_rows += f"<tr><td>Architecture</td><td>{_e(arch_label)}</td></tr>"
    if fw["chip"]:
        fw_rows += f"<tr><td>Chip</td><td>{_e(fw['chip'])}</td></tr>"
    for line in fw["firmware_lines"]:
        if ":" in line:
            k, v = line.split(":", 1)
            fw_rows += f"<tr><td>{_e(k.strip())}</td><td>{_e(v.strip())}</td></tr>"
    for k, v in fw.get("bridge_fields", {}).items():
        fw_rows += f"<tr><td>{_e(k)}</td><td>{_e(v)}</td></tr>"

    firmware_html = f"""
    <table>
      <thead><tr><th>Field</th><th>Value</th></tr></thead>
      <tbody>{fw_rows}</tbody>
    </table>"""

    # ── CVE table ─────────────────────────────────────────────────────────────
    if not sofa.get("found"):
        err = sofa.get("error", "CVE data unavailable.")
        cve_html = f'<p class="muted warn">⚠ {_e(err)}</p>'
    elif not sofa["cves"]:
        cve_html = '<p class="muted">No CVE entries found for this release.</p>'
    else:
        cve_rows = ""
        for entry in sofa["cves"]:
            exploit_cell = (
                '<span class="tag red">🔴 YES</span>'
                if entry["exploited"]
                else '<span class="tag green">No</span>'
            )
            cve_link = (
                f'<a href="{_e(entry["url"])}" target="_blank">{_e(entry["id"])}</a>'
                if entry["url"]
                else _e(entry["id"])
            )
            cvss = _e(str(entry["cvss"])) if entry["cvss"] is not None else "—"
            desc = _e(entry["description"]) if entry["description"] else "—"
            row_class = ' class="exploited-row"' if entry["exploited"] else ""
            cve_rows += f"""
            <tr{row_class}>
              <td class="mono">{cve_link}</td>
              <td>{exploit_cell}</td>
              <td>{cvss}</td>
              <td class="desc">{desc}</td>
            </tr>"""

        rel_info = ""
        if sofa.get("security_url"):
            rel_info = (
                f'<p class="muted">Apple security notes: '
                f'<a href="{_e(sofa["security_url"])}" target="_blank">'
                f'{_e(sofa["security_url"])}</a></p>'
            )

        cve_html = f"""
        {rel_info}
        <div style="overflow-x:auto">
        <table id="cveTable">
          <thead>
            <tr>
              <th onclick="sortTable(0)" class="sortable">CVE ID ⇅</th>
              <th onclick="sortTable(1)" class="sortable">Exploited ⇅</th>
              <th onclick="sortTable(2)" class="sortable">CVSS ⇅</th>
              <th>Description</th>
            </tr>
          </thead>
          <tbody>{cve_rows}</tbody>
        </table>
        </div>"""

    # ── Assemble HTML ─────────────────────────────────────────────────────────
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>macOS Update Report — {_e(product)} {_e(version)}</title>
  <style>
    *, *::before, *::after {{ box-sizing: border-box; margin: 0; padding: 0; }}

    :root {{
      --bg:        #0d1117;
      --surface:   #161b22;
      --border:    #30363d;
      --text:      #e6edf3;
      --muted:     #8b949e;
      --accent:    #58a6ff;
      --green:     #3fb950;
      --yellow:    #d29922;
      --red:       #f85149;
      --red-dim:   rgba(248,81,73,.12);
      --radius:    8px;
      --mono:      "SF Mono", "Fira Code", monospace;
    }}

    body {{
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.6;
      padding: 2rem 1.5rem;
      max-width: 1100px;
      margin: 0 auto;
    }}

    /* ── Header ── */
    .report-header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 1.5rem;
      margin-bottom: 2rem;
    }}
    .report-header h1 {{
      font-size: 1.6rem;
      font-weight: 700;
      display: flex;
      align-items: center;
      gap: .5rem;
    }}
    .report-header p {{ color: var(--muted); font-size: .85rem; margin-top: .4rem; }}

    /* ── Summary strip ── */
    .summary {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 1rem;
      margin-bottom: 2.5rem;
    }}
    .card {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      padding: 1rem 1.2rem;
    }}
    .card .label {{ font-size: .75rem; color: var(--muted); text-transform: uppercase; letter-spacing: .06em; }}
    .card .value {{ font-size: 1.4rem; font-weight: 700; margin-top: .2rem; }}
    .card .value.green  {{ color: var(--green);  }}
    .card .value.yellow {{ color: var(--yellow); }}
    .card .value.red    {{ color: var(--red);    }}

    /* ── Sections ── */
    section {{ margin-bottom: 2.5rem; }}
    section h2 {{
      font-size: 1rem;
      font-weight: 600;
      text-transform: uppercase;
      letter-spacing: .08em;
      color: var(--accent);
      border-bottom: 1px solid var(--border);
      padding-bottom: .5rem;
      margin-bottom: 1rem;
    }}

    /* ── Tables ── */
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: .88rem;
    }}
    th, td {{
      text-align: left;
      padding: .55rem .8rem;
      border-bottom: 1px solid var(--border);
    }}
    th {{
      color: var(--muted);
      font-weight: 600;
      font-size: .78rem;
      text-transform: uppercase;
      letter-spacing: .06em;
      background: var(--surface);
    }}
    th.sortable {{ cursor: pointer; user-select: none; }}
    th.sortable:hover {{ color: var(--text); }}
    tr:hover td {{ background: rgba(255,255,255,.03); }}
    tr.exploited-row td {{ background: var(--red-dim); }}

    .desc {{ color: var(--muted); max-width: 500px; font-size: .82rem; }}
    .mono {{ font-family: var(--mono); font-size: .83rem; }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}

    /* ── Tags / badges ── */
    .tag {{
      display: inline-block;
      font-size: .72rem;
      font-weight: 600;
      padding: .15rem .5rem;
      border-radius: 20px;
      white-space: nowrap;
    }}
    .tag.green  {{ background: rgba(63,185,80,.15);  color: var(--green);  border: 1px solid rgba(63,185,80,.4);  }}
    .tag.yellow {{ background: rgba(210,153,34,.15); color: var(--yellow); border: 1px solid rgba(210,153,34,.4); }}
    .tag.red    {{ background: rgba(248,81,73,.15);  color: var(--red);    border: 1px solid rgba(248,81,73,.4);  }}

    .badge {{ display:inline-block; margin:.2rem .2rem 0 0; }}

    .muted {{ color: var(--muted); font-size: .88rem; }}
    .warn  {{ color: var(--yellow); }}

    /* ── Filter bar ── */
    .filter-bar {{
      display: flex;
      gap: .6rem;
      margin-bottom: .8rem;
      flex-wrap: wrap;
      align-items: center;
    }}
    #searchBox {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      color: var(--text);
      padding: .4rem .75rem;
      font-size: .85rem;
      width: 240px;
    }}
    #searchBox:focus {{ outline: none; border-color: var(--accent); }}
    .filter-btn {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: var(--radius);
      color: var(--muted);
      padding: .35rem .75rem;
      font-size: .8rem;
      cursor: pointer;
    }}
    .filter-btn.active {{ border-color: var(--accent); color: var(--accent); }}

    /* ── Footer ── */
    footer {{
      margin-top: 3rem;
      padding-top: 1rem;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-size: .78rem;
    }}
  </style>
</head>
<body>

<div class="report-header">
  <h1>🍎 macOS Update Intelligence Report</h1>
  <p>Generated {_e(now)} &nbsp;·&nbsp; CVE data: <a href="https://sofa.macadmins.io" target="_blank">SOFA · MacAdmins</a></p>
</div>

<!-- Summary cards -->
<div class="summary">
  <div class="card">
    <div class="label">macOS Version</div>
    <div class="value">{_e(version)}</div>
  </div>
  <div class="card">
    <div class="label">Build</div>
    <div class="value" style="font-size:1.1rem">{_e(build)}</div>
  </div>
  <div class="card">
    <div class="label">Pending Updates</div>
    <div class="value {'yellow' if update_count else 'green'}">{update_count}</div>
  </div>
  <div class="card">
    <div class="label">CVEs Patched</div>
    <div class="value {'red' if total_cves and total_cves != '—' else 'green'}">{total_cves}</div>
  </div>
  <div class="card">
    <div class="label">Actively Exploited</div>
    <div class="value {'red' if exploited_cnt else 'green'}">{exploited_cnt}</div>
  </div>
</div>

<!-- Section 1: Updates -->
<section>
  <h2>① Available Software Updates</h2>
  {updates_html}
</section>

<!-- Section 2: Firmware -->
<section>
  <h2>② Firmware &amp; Hardware Info</h2>
  {firmware_html}
</section>

<!-- Section 3: CVEs -->
<section>
  <h2>③ Patched Vulnerabilities</h2>
  {'<p>' + _e(sofa.get('release_name','')) + '  ·  Released ' + _e(sofa.get('release_date','')) + '  ' + exploit_badge + '</p><br>' if sofa.get('found') else ''}
  <div class="filter-bar">
    <input id="searchBox" type="search" placeholder="Filter CVEs…" oninput="filterTable()" />
    <button class="filter-btn" id="btnAll"       onclick="setFilter('all')"      >All</button>
    <button class="filter-btn" id="btnExploited" onclick="setFilter('exploited')">Exploited only</button>
  </div>
  {cve_html}
</section>

{''.join(_build_unpatched_section(u) for u in sofa.get('unpatched', []))}

<footer>
  Data sourced from SOFA by MacAdmins (<a href="https://sofa.macadmins.io" target="_blank">sofa.macadmins.io</a>).
  Report generated by macos_update_info.py.
</footer>

<script>
  let currentFilter = 'all';

  function filterTable() {{
    const q = document.getElementById('searchBox').value.toLowerCase();
    const rows = document.querySelectorAll('#cveTable tbody tr');
    rows.forEach(row => {{
      const text = row.textContent.toLowerCase();
      const matchesSearch = text.includes(q);
      const matchesFilter = currentFilter === 'all' || row.classList.contains('exploited-row');
      row.style.display = (matchesSearch && matchesFilter) ? '' : 'none';
    }});
  }}

  function setFilter(type) {{
    currentFilter = type;
    document.getElementById('btnAll').classList.toggle('active', type === 'all');
    document.getElementById('btnExploited').classList.toggle('active', type === 'exploited');
    filterTable();
  }}

  function sortTable(col) {{
    const table = document.getElementById('cveTable');
    if (!table) return;
    const tbody = table.querySelector('tbody');
    const rows  = Array.from(tbody.querySelectorAll('tr'));
    const asc   = table.dataset.sortCol == col && table.dataset.sortDir === 'asc';
    rows.sort((a, b) => {{
      const av = a.cells[col]?.textContent.trim() ?? '';
      const bv = b.cells[col]?.textContent.trim() ?? '';
      return asc ? bv.localeCompare(av, undefined, {{numeric:true}})
                 : av.localeCompare(bv, undefined, {{numeric:true}});
    }});
    rows.forEach(r => tbody.appendChild(r));
    table.dataset.sortCol = col;
    table.dataset.sortDir = asc ? 'desc' : 'asc';
  }}

  // Initialise button states
  document.getElementById('btnAll').classList.add('active');
</script>
</body>
</html>"""


# ──────────────────────────────────────────────────────────────────────────────
# Launch Agent management
# ──────────────────────────────────────────────────────────────────────────────
AGENT_LABEL   = "com.user.macos-update-info"
AGENT_PLIST   = Path.home() / "Library/LaunchAgents" / f"{AGENT_LABEL}.plist"
AGENT_LOG_OUT = Path.home() / "Library/Logs" / "macos-update-info.log"
AGENT_LOG_ERR = Path.home() / "Library/Logs" / "macos-update-info-error.log"


def _parse_time(time_str: str) -> tuple[int, int]:
    """Parse 'HH:MM' into (hour, minute). Raises ValueError on bad input."""
    parts = time_str.strip().split(":")
    if len(parts) != 2:
        raise ValueError
    h, m = int(parts[0]), int(parts[1])
    if not (0 <= h <= 23 and 0 <= m <= 59):
        raise ValueError
    return h, m


def install_agent(schedule: str, at: str, out_dir: str | None) -> None:
    """Write and load a Launch Agent plist for this script."""
    script = Path(__file__).resolve()

    try:
        hour, minute = _parse_time(at)
    except ValueError:
        print(f"  ✗  Invalid time '{at}'. Use HH:MM format (e.g. 09:00).", file=sys.stderr)
        sys.exit(1)

    # Build the output directory argument
    report_dir = Path(out_dir).expanduser() if out_dir else Path.home() / "Documents" / "macos-update-reports"

    # Build StartCalendarInterval block
    schedule_lower = schedule.lower()
    if schedule_lower == "daily":
        interval_xml = f"""\
    <key>StartCalendarInterval</key>
    <dict>
        <key>Hour</key>   <integer>{hour}</integer>
        <key>Minute</key> <integer>{minute}</integer>
    </dict>"""
    elif schedule_lower == "weekly":
        interval_xml = f"""\
    <key>StartCalendarInterval</key>
    <dict>
        <key>Weekday</key> <integer>2</integer>
        <key>Hour</key>    <integer>{hour}</integer>
        <key>Minute</key>  <integer>{minute}</integer>
    </dict>"""
    elif schedule_lower == "login":
        interval_xml = "    <key>RunAtLoad</key>\n    <true/>"
    else:
        print(f"  ✗  Unknown schedule '{schedule}'. Choose: daily, weekly, login.", file=sys.stderr)
        sys.exit(1)

    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{AGENT_LABEL}</string>

    <key>ProgramArguments</key>
    <array>
        <string>{sys.executable}</string>
        <string>{script}</string>
        <string>--no-color</string>
        <string>--out</string>
        <string>{report_dir}</string>
    </array>

{interval_xml}

    <key>StandardOutPath</key>
    <string>{AGENT_LOG_OUT}</string>

    <key>StandardErrorPath</key>
    <string>{AGENT_LOG_ERR}</string>

    <!-- Retry if the machine was asleep when the job was due -->
    <key>StartInterval</key>
    <integer>0</integer>
</dict>
</plist>
"""

    # Remove StartInterval placeholder (only used for comment clarity above)
    plist = re.sub(r"\s*<!-- Retry.*?-->\s*<key>StartInterval</key>\s*<integer>0</integer>", "", plist, flags=re.DOTALL)

    AGENT_PLIST.parent.mkdir(parents=True, exist_ok=True)
    report_dir.mkdir(parents=True, exist_ok=True)
    AGENT_LOG_OUT.parent.mkdir(parents=True, exist_ok=True)

    # Unload any existing version first
    run(f"launchctl unload '{AGENT_PLIST}' 2>/dev/null")

    AGENT_PLIST.write_text(plist, encoding="utf-8")

    _, code = run(f"launchctl load '{AGENT_PLIST}'")
    if code != 0:
        print(f"  ✗  Installed plist but launchctl load failed (exit {code}).", file=sys.stderr)
        print(f"     Try manually: launchctl load '{AGENT_PLIST}'", file=sys.stderr)
        sys.exit(1)

    schedule_desc = {
        "daily":  f"daily at {at}",
        "weekly": f"every Monday at {at}",
        "login":  "at login",
    }[schedule_lower]

    print(f"\n  ✓  Launch Agent installed — runs {schedule_desc}")
    print(f"     Plist   : {AGENT_PLIST}")
    print(f"     Reports : {report_dir}")
    print(f"     Logs    : {AGENT_LOG_OUT}")
    print(f"\n  To uninstall:  {Path(__file__).name} --uninstall\n")


def uninstall_agent() -> None:
    """Unload and remove the Launch Agent plist."""
    if not AGENT_PLIST.exists():
        print(f"  ⚠  No agent found at {AGENT_PLIST}")
        return

    run(f"launchctl unload '{AGENT_PLIST}' 2>/dev/null")
    AGENT_PLIST.unlink()
    print(f"  ✓  Launch Agent removed ({AGENT_PLIST})")


# ──────────────────────────────────────────────────────────────────────────────
# Entry point
# ──────────────────────────────────────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="macOS update size, firmware info, and SOFA CVE report.",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colours")
    parser.add_argument("--json",     action="store_true", help="Print JSON to stdout (no HTML)")
    parser.add_argument(
        "--out", default=None,
        help="Output directory for HTML report (default: ./macos_update_report/)"
    )
    parser.add_argument(
        "--sofa-file", default=None, metavar="PATH",
        help="Use a local SOFA JSON file instead of fetching from the network."
    )
    # ── Launch Agent ──────────────────────────────────────────────────────────
    parser.add_argument(
        "--install", metavar="SCHEDULE", nargs="?", const="daily",
        help="Install a Launch Agent to run automatically.\n"
             "SCHEDULE: daily (default), weekly, or login"
    )
    parser.add_argument(
        "--at", metavar="HH:MM", default="09:00",
        help="Time to run when using --install daily/weekly (default: 09:00)"
    )
    parser.add_argument(
        "--uninstall", action="store_true",
        help="Remove the installed Launch Agent"
    )
    args = parser.parse_args()

    # ── Handle agent commands before doing any real work ──────────────────────
    if args.uninstall:
        uninstall_agent()
        return

    if args.install is not None:
        install_agent(schedule=args.install, at=args.at, out_dir=args.out)
        return

    global USE_COLOR
    if args.no_color or not sys.stdout.isatty():
        USE_COLOR = False

    # ── Gather all data ───────────────────────────────────────────────────────
    ver_info            = get_macos_version()
    version             = ver_info.get("ProductVersion", "")
    updates, raw_out    = get_available_updates()
    print(c(DIM, "  Gathering firmware info…"))
    fw                  = get_firmware_info()
    # Build list of (version, display_name) for macOS-only pending updates
    macos_pending = [
        (u["version"], u.get("title") or u.get("label", ""))
        for u in updates
        if u.get("version") and "macos" in (u.get("title") or u.get("label") or "").lower()
    ]
    sofa = get_sofa_cve_data(version, pending_updates=macos_pending, local_file=args.sofa_file)

    # ── Output ────────────────────────────────────────────────────────────────
    if args.json:
        print(json.dumps({
            "generated":    datetime.now().isoformat(timespec="seconds"),
            "macos_version": ver_info,
            "updates":       updates,
            "firmware": {
                "arch":            fw["arch"],
                "is_apple_silicon": fw["is_as"],
                "chip":            fw["chip"],
                "firmware_lines":  fw["firmware_lines"],
                "bridge_fields":   fw["bridge_fields"],
            },
            "sofa": sofa,
        }, indent=2))
        return

    print_terminal_report(ver_info, updates, raw_out, fw, sofa)

    # ── HTML export ───────────────────────────────────────────────────────────
    # Default: macos_update_report/ in the current working directory so the
    # script is portable — run it from anywhere and output lands nearby.
    out_dir = Path(args.out).expanduser() if args.out else Path.cwd() / "macos_update_report"
    out_dir.mkdir(parents=True, exist_ok=True)

    timestamp = datetime.now().strftime("%Y-%m-%d-%H-%M-%S")
    html_path = out_dir / f"report-{timestamp}.html"
    html_path.write_text(build_html(ver_info, updates, fw, sofa), encoding="utf-8")

    print(c(BOLD+GREEN, f"  ✓ HTML report saved →  {html_path}"))
    print(c(DIM,         "    Open it in any browser.\n"))


if __name__ == "__main__":
    main()
