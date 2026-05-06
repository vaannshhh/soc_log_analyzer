import re
import os
from urllib.parse import unquote

FAILED_LOGINS = {}

# ---------------------------------------------------------------------------
# Payload File Loader
# ---------------------------------------------------------------------------
# Payload files live in:  data/payloads/sqli.txt  |  xss.txt  |  ssti.txt
# Format: one payload per line; lines starting with '#' or blank are skipped.
# The hardcoded lists below act as FALLBACKS if a file is missing.
# ---------------------------------------------------------------------------

_PAYLOAD_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "data", "payloads")

def _load_payloads(filename: str, fallback: list) -> list:
    """Load payloads from a text file, stripping comments and blank lines."""
    filepath = os.path.join(_PAYLOAD_DIR, filename)
    if not os.path.exists(filepath):
        return fallback
    payloads = []
    with open(filepath, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                payloads.append(line.lower())
    return payloads if payloads else fallback


# ── Fallback defaults (used only if the .txt file is missing) ──────────────
_SQLI_FALLBACK = [
    "' or 1=1", '" or 1=1', "' or '1'='1", "'--", "--",
    "'; drop table", "union select", "select * from",
    "insert into", "drop table", "sleep(", "benchmark(",
]

_XSS_FALLBACK = [
    "<script>", "</script>", "javascript:", "onerror=", "onload=",
    "<img", "<svg", "alert(", "document.cookie",
]

_SSTI_FALLBACK = [
    "{{7*7}}", "{{config}}", "{{", "{%", "${", "#{",
]

# ── Load payloads at module import (once per server start) ─────────────────
SQLI_PAYLOADS = _load_payloads("sqli.txt", _SQLI_FALLBACK)
XSS_PAYLOADS  = _load_payloads("xss.txt",  _XSS_FALLBACK)
SSTI_PAYLOADS = _load_payloads("ssti.txt",  _SSTI_FALLBACK)

print(f"[RuleEngine] Loaded {len(SQLI_PAYLOADS)} SQLi | {len(XSS_PAYLOADS)} XSS | {len(SSTI_PAYLOADS)} SSTI payloads")


def check_rules(log_entry, threat_ips=None):
    """
    Apply rule-based detection rules for SOC alerts.

    Critical  → Possible DoS Attack, Brute Force, Honeypot Compromised,
                Unrestricted File Upload
    High      → Threat Intel Match, SQLi, XSS, LFI, Command Injection,
                SSTI, Sensitive Endpoint Access
    Medium    → PortScan, Wrong password (< 15 attempts)
    Low       → Long Flow Session, Wrong password (text log), System Error
    """
    if threat_ips is None:
        threat_ips = set()

    alerts = []

    dest_port = log_entry.get('normalized_dest_port', log_entry.get('Destination Port', 0))
    try:
        dest_port = int(dest_port)
    except (ValueError, TypeError):
        dest_port = 0

    flow_duration = log_entry.get('Flow Duration', 0)
    fwd_packets   = log_entry.get('Total Fwd Packets', 0)
    source_ip     = str(log_entry.get('normalized_source_ip', log_entry.get('Source IP', 'Unknown')))

    # ── Threat Intel Match ────────────────────────────────────────── [CRITICAL]
    if source_ip in threat_ips:
        alerts.append({"attack_type": "Threat Intel Match", "severity": "Critical",
                        "description": f"Traffic from known malicious IP ({source_ip})."})

    # ── Port Scan ─────────────────────────────────────────────────── [MEDIUM]
    if dest_port in [22, 23, 3389, 445, 8888] and fwd_packets < 5 and flow_duration < 100000:
        alerts.append({"attack_type": "Suspected PortScan", "severity": "Medium",
                        "description": f"Brief unestablished connection to critical port {dest_port}."})

    # ── Possible DoS ──────────────────────────────────────────────── [CRITICAL]
    if fwd_packets > 1000:
        alerts.append({"attack_type": "Possible DoS Attack", "severity": "Critical",
                        "description": "Abnormal volume of forward packets detected in a single flow."})

    # ── Long Flow ─────────────────────────────────────────────────── [LOW]
    if flow_duration > 100000000:
        alerts.append({"attack_type": "Long Flow Session", "severity": "Low",
                        "description": "Unusually long network flow duration detected."})

    # ── Unstructured Text Log Rules ───────────────────────────────────────
    raw_log     = str(log_entry.get('raw_log', ''))
    scan_target = ''

    if raw_log and raw_log != '0':
        try:
            decoded_log = unquote(raw_log)
        except Exception:
            decoded_log = raw_log

        full_scan   = (raw_log + ' ' + decoded_log).lower()
        post_match  = re.search(r'POSTDATA=\[(.+?)\]', raw_log, re.IGNORECASE)
        post_data   = post_match.group(1).lower() if post_match else ''
        scan_target = full_scan + ' ' + post_data

        # ── Brute Force ───────────────────────────────────────────── [CRITICAL]
        if '(FAILED LOGIN)' in raw_log:
            FAILED_LOGINS[source_ip] = FAILED_LOGINS.get(source_ip, 0) + 1
            if FAILED_LOGINS[source_ip] >= 15:
                alerts.append({"attack_type": "Brute Force", "severity": "Critical",
                                "description": f"15+ failed login attempts detected from {source_ip}."})
                FAILED_LOGINS[source_ip] = 0
            else:
                alerts.append({"attack_type": "Wrong password", "severity": "Medium",
                                "description": f"Failed login attempt #{FAILED_LOGINS[source_ip]} from {source_ip}."})
        elif 'failed password' in scan_target or 'authentication failure' in scan_target:
            alerts.append({"attack_type": "Wrong password", "severity": "Low",
                            "description": "Authentication failure recorded in logs."})

        # ── Honeypot Compromised ──────────────────────────────────── [CRITICAL]
        if '(HONEYPOT ACCESSED)' in raw_log:
            alerts.append({"attack_type": "Honeypot Compromised", "severity": "Critical",
                            "description": f"IP {source_ip} accessed the protected honeypot portal!"})

        # ── Unrestricted File Upload ──────────────────────────────── [CRITICAL]
        upload_match = re.search(r'UPLOADED_FILE=\[(.+?)\]', raw_log, re.IGNORECASE)
        if upload_match:
            filename = upload_match.group(1).lower()
            if not filename.endswith(('.jpg', '.jpeg', '.png')):
                alerts.append({"attack_type": "Unrestricted File Upload", "severity": "Critical",
                                "description": f"Attempted to upload a potentially malicious file: {filename}"})

        # ── System Error ──────────────────────────────────────────── [LOW]
        if 'error' in scan_target and not any(kw in raw_log for kw in ['(FAILED LOGIN)', '(HONEYPOT ACCESSED)']):
            alerts.append({"attack_type": "System Error", "severity": "Low",
                            "description": "System error or exception recorded in text log."})

    # ── SQLi ──────────────────────────────────────────────────────── [HIGH]
    if any(p in scan_target for p in SQLI_PAYLOADS):
        alerts.append({"attack_type": "SQLi Attempt", "severity": "High",
                        "description": "SQL injection payload matched."})

    # ── XSS ───────────────────────────────────────────────────────── [HIGH]
    if any(p in scan_target for p in XSS_PAYLOADS):
        alerts.append({"attack_type": "XSS Attempt", "severity": "High",
                        "description": "XSS payload matched."})

    # ── LFI ──────────────────────────────────────── [HIGH]
    LFI_PAYLOADS = [
        "../", "..\\/", "/etc/passwd", "/etc/shadow",
        "boot.ini", "windows/system32", "win.ini", "proc/self/environ"
    ]
    if any(p in scan_target for p in LFI_PAYLOADS):
        alerts.append({"attack_type": "Path Traversal / LFI", "severity": "High",
                        "description": "Path traversal payload matched."})

    # ── Command Injection ─────────────────────────────────────────── [HIGH]
    CMD_PAYLOADS = [
        "; ls", "; cat", "&&", "||", "| wget", "| curl",
        "$(whoami)", "`whoami`", "; id", "; uname", "/bin/bash", "/bin/sh"
    ]
    if any(p in scan_target for p in CMD_PAYLOADS):
        alerts.append({"attack_type": "Command Injection", "severity": "High",
                        "description": "Command injection payload matched."})

    # ── SSTI ──────────────────────────────────────────────────────── [HIGH]
    if any(p in scan_target for p in SSTI_PAYLOADS):
        alerts.append({"attack_type": "SSTI Attempt", "severity": "High",
                        "description": "Template injection payload matched."})

    # ── Sensitive Endpoint Enumeration ────────────────────────────── [HIGH]
    SENSITIVE_ENDPOINTS = [
        ".env", ".git/", "wp-config.php", "/admin", "/wp-admin",
        "phpinfo.php", ".htaccess", "server-status", "config.json", "/backup"
    ]
    if any(e in raw_log for e in SENSITIVE_ENDPOINTS):
        alerts.append({"attack_type": "Sensitive Endpoint Access Attempt", "severity": "High",
                        "description": "Attempted access to critical configuration or admin paths."})

    return alerts
