from flask import Flask, jsonify, render_template, send_file, request, session, redirect, url_for
from functools import wraps
import pandas as pd
from modules.rule_engine import check_rules
from modules.report_gen import generate_csv_report
from modules.chain_store import load_chain, append_log_to_chain, reset_chain, get_chain_stats
from modules.tamper_evident import verify_chain
import os
import numpy as np
import uuid
import threading

app = Flask(__name__)
app.secret_key = os.urandom(24)   # session signing key

# ---------------------------------------------------------------------------
# User Store  (role: 'admin' | 'user')
# ---------------------------------------------------------------------------
USERS = {
    "vansh": {"password": "admin", "role": "admin"},
    "user":  {"password": "user",  "role": "user"},
}

# ---------------------------------------------------------------------------
# Auth Decorator — require_auth(roles)
# roles=None  → any authenticated user
# roles=['admin'] → admin only
# ---------------------------------------------------------------------------
def require_auth(roles=None):
    """
    Protect a route — redirect unauthenticated users to /login.
    Browser page requests  → HTTP 302 redirect to /login?next=<path>
    AJAX / JSON API calls  → HTTP 401 JSON (JS handles redirect)
    """
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            if 'username' not in session:
                # AJAX call (fetch / XHR) — return 401 JSON so JS can handle
                wants_json = (
                    request.is_json
                    or request.headers.get('X-Requested-With') == 'XMLHttpRequest'
                    or request.accept_mimetypes.best == 'application/json'
                )
                if wants_json:
                    return jsonify({"error": "Unauthorized. Please login at /login."}), 401
                # Normal browser visit — redirect to login
                login_url = url_for('login') + '?next=' + request.path
                return redirect(login_url)
            if roles and session.get('role') not in roles:
                return jsonify({"error": "Forbidden. Insufficient privileges."}), 403
            return f(*args, **kwargs)
        return wrapper
    return decorator

# ---------------------------------------------------------------------------
# Blockchain — Tamper-Evident Log Chain
# Loaded once at startup; appended to on every log ingest.
# ---------------------------------------------------------------------------
LOG_CHAIN = load_chain()

# Track last known tamper state so the dashboard can show a persistent banner
TAMPER_ALERT_ACTIVE = False

CHAT_HISTORY = []

LOG_ID_LOCK = threading.Lock()
GLOBAL_LOG_ID_COUNTER = 0


ALERTS_DATA = []
RECENT_LOGS = []
MAX_LOGS = 200
STATS = {
    "total_logs_processed": 0,
    "total_alerts": 0,
    "critical": 0,
    "high": 0,
    "medium": 0,
    "low": 0
}
THREAT_IPS = set()
AUTO_BLOCKED_IPS = set()   # IPs auto-blocked due to Critical severity alerts

if os.path.exists('data/threat_ips.txt'):
    with open('data/threat_ips.txt', 'r') as f:
        THREAT_IPS = {line.strip() for line in f if line.strip()}

# ---------------------------------------------------------------------------
# Auth Routes
# ---------------------------------------------------------------------------

@app.route('/login', methods=['GET', 'POST'])
def login():
    error = None
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        user = USERS.get(username)
        if user and user['password'] == password:
            session['username'] = username
            session['role']     = user['role']
            next_url = request.args.get('next', '/')
            return redirect(next_url)
        error = 'Invalid username or password.'
    next_url = request.args.get('next', '/')
    return render_template('login.html', error=error, next=next_url)

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

# ---------------------------------------------------------------------------
# App Routes
# ---------------------------------------------------------------------------

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/upload')
@require_auth()          # redirect to /login if not authenticated
def upload_page():
    return render_template('upload.html',
                           username=session.get('username'),
                           role=session.get('role'))

@app.route('/search')
@require_auth()          # redirect to /login if not authenticated
def search_page():
    return render_template('search.html',
                           username=session.get('username'),
                           role=session.get('role'))

@app.route('/rag')
def rag_page():
    return render_template('rag.html')

@app.route('/api/clear', methods=['POST'])
def clear_logs():
    global ALERTS_DATA, STATS, RECENT_LOGS, THREAT_IPS, GLOBAL_LOG_ID_COUNTER
    ALERTS_DATA = []
    RECENT_LOGS = []
    STATS = {"total_logs_processed": 0, "total_alerts": 0, "critical": 0, "high": 0, "medium": 0, "low": 0}
    with LOG_ID_LOCK:
        GLOBAL_LOG_ID_COUNTER = 0
    
    return jsonify({"status": "cleared"})

# ---------------------------------------------------------------------------
# Tamper-Evident Blockchain Routes
# ---------------------------------------------------------------------------

@app.route('/chain')
def chain_viewer():
    """Render the blockchain audit/viewer page."""
    stats = get_chain_stats(LOG_CHAIN)
    return render_template('chain.html', stats=stats)

@app.route('/api/chain', methods=['GET'])
def get_chain():
    """Return the full chain with optional pagination."""
    page = request.args.get('page', default=1, type=int)
    per_page = request.args.get('per_page', default=20, type=int)
    start = max(0, len(LOG_CHAIN) - page * per_page)
    end   = max(0, len(LOG_CHAIN) - (page - 1) * per_page)
    blocks = LOG_CHAIN[start:end][::-1]   # newest first
    return jsonify({
        "chain": blocks,
        "stats": get_chain_stats(LOG_CHAIN),
        "page": page,
        "per_page": per_page,
        "total_pages": max(1, (len(LOG_CHAIN) + per_page - 1) // per_page)
    })

@app.route('/api/chain/verify', methods=['GET'])
def verify_chain_integrity():
    """Run a full cryptographic integrity audit on the chain."""
    global TAMPER_ALERT_ACTIVE
    report = verify_chain(LOG_CHAIN)
    TAMPER_ALERT_ACTIVE = not report["valid"]
    return jsonify(report)

@app.route('/api/chain/reset', methods=['POST'])
def reset_chain_endpoint():
    """Wipe the chain and start fresh from a new genesis block."""
    global LOG_CHAIN, TAMPER_ALERT_ACTIVE
    LOG_CHAIN = reset_chain()
    TAMPER_ALERT_ACTIVE = False
    return jsonify({"status": "reset", "message": "Chain wiped. New genesis block created.", "genesis_hash": LOG_CHAIN[0]['hash']})

# ---------------------------------------------------------------------------
# DEMO-ONLY: Tamper Simulation Endpoints
# These intentionally corrupt the chain WITHOUT updating the block hash so
# that /api/chain/verify will detect and flag the violation.
# ---------------------------------------------------------------------------

@app.route('/api/chain/demo/edit', methods=['POST'])
def demo_edit_block():
    """
    Demo: Silently overwrite a block's log_data with attacker-supplied content.
    The stored hash is NOT updated → verification will detect the mismatch.
    """
    global TAMPER_ALERT_ACTIVE
    data = request.json
    block_index = data.get('block_index')
    new_content = data.get('new_content', '')

    if block_index is None:
        return jsonify({"error": "block_index is required"}), 400

    # Find the block by its index field (not list position, in case of deletions)
    target = next((b for b in LOG_CHAIN if b['index'] == block_index), None)
    if target is None:
        return jsonify({"error": f"Block #{block_index} not found in chain"}), 404

    old_content = target['log_data'].get('raw_log', str(target['log_data']))

    # SILENT mutation — hash intentionally left stale
    target['log_data']['raw_log'] = new_content
    target['log_data']['_tampered_demo'] = True

    # Persist the corrupted chain to disk
    from modules.chain_store import _save_chain
    _save_chain(LOG_CHAIN)
    TAMPER_ALERT_ACTIVE = True          # pre-flag so dashboard shows alert

    return jsonify({
        "status": "tampered",
        "message": f"Block #{block_index} log_data silently overwritten. Hash NOT updated. Run /api/chain/verify to detect.",
        "block_index": block_index,
        "old_content": old_content[:120],
        "new_content": new_content[:120]
    })


@app.route('/api/chain/demo/delete', methods=['POST'])
def demo_delete_block():
    """
    Demo: Remove a block from the middle of the chain.
    This breaks the previous_hash linkage of the next block.
    """
    global LOG_CHAIN, TAMPER_ALERT_ACTIVE
    data = request.json
    block_index = data.get('block_index')

    if block_index is None:
        return jsonify({"error": "block_index is required"}), 400
    if block_index == 0:
        return jsonify({"error": "Cannot delete the Genesis block (index 0)"}), 400

    original_len = len(LOG_CHAIN)
    LOG_CHAIN = [b for b in LOG_CHAIN if b['index'] != block_index]

    if len(LOG_CHAIN) == original_len:
        return jsonify({"error": f"Block #{block_index} not found"}), 404

    # Persist the corrupted chain
    from modules.chain_store import _save_chain
    _save_chain(LOG_CHAIN)
    TAMPER_ALERT_ACTIVE = True

    return jsonify({
        "status": "deleted",
        "message": f"Block #{block_index} removed from chain. Chain linkage is now broken. Run /api/chain/verify to detect.",
        "remaining_blocks": len(LOG_CHAIN)
    })

@app.route('/api/ingest_stream', methods=['POST'])
def ingest_stream():
    global ALERTS_DATA, STATS, GLOBAL_LOG_ID_COUNTER
    data = request.json
    if not data:
        return jsonify({"error": "No JSON data provided"}), 400
        
    df = pd.DataFrame([data])
    is_raw_text = 'raw_log' in df.columns or len(df.columns) <= 1
    
    from modules.normalizer import normalize_logs
    df = normalize_logs(df, is_raw_text=is_raw_text)
    
    df['simulated_timestamp'] = pd.Timestamp.now()
    
    # Calculate starting ID for this batch atomically
    with LOG_ID_LOCK:
        start_id = GLOBAL_LOG_ID_COUNTER + 1
        GLOBAL_LOG_ID_COUNTER += len(df)
    
    # Store Raw Log + append to tamper-evident blockchain
    for i, (_, row) in enumerate(df.iterrows()):
        current_id = start_id + i
        log_entry = {
            "log_id": current_id,
            "timestamp": row.get('simulated_timestamp', pd.Timestamp.now()).strftime('%Y-%m-%d %H:%M:%S') if hasattr(row.get('simulated_timestamp'), 'strftime') else str(row.get('simulated_timestamp')),
            "source_ip": str(row.get('normalized_source_ip', 'Unknown')),
            "log_type": str(row.get('normalized_log_type', 'Unknown')),
            "raw_log": str(row.get('raw_log', '(Structured Flow Record)'))[:150]
        }
        RECENT_LOGS.append(log_entry)
        # Blockchain: seal this log entry into the chain
        append_log_to_chain(LOG_CHAIN, log_entry)
    if len(RECENT_LOGS) > MAX_LOGS:
        del RECENT_LOGS[:-MAX_LOGS]
        
    new_alerts = []
    for i, (_, row) in enumerate(df.iterrows()):
        current_id = start_id + i
        rule_findings = check_rules(row, THREAT_IPS)
        ip_address = row.get('normalized_source_ip', row.get('Source IP', 'Unknown IP'))
        if ip_address == 0 or ip_address == '0':
            ip_address = 'Unknown IP'
        endpoint = str(row.get('normalized_dest_port', row.get('Destination Port', 'Unknown Port')))
        if endpoint == '0' or endpoint == '0.0':
            endpoint = 'Unknown Port'
            
        for alert in rule_findings:
            action = "Investigate flow."
            if "PortScan" in alert['attack_type']: action = "Monitor IP for lateral movement."
            if "DoS" in alert['attack_type']: action = "Enable anti-DDoS mitigation policies."
            new_alerts.append({
                 "timestamp": str(row.get('simulated_timestamp', '')).split('.')[0],
                 "ip_address": ip_address,
                 "log_id": str(current_id),
                 "attack_type": alert['attack_type'],
                 "severity": alert['severity'],
                 "description": alert['description'],
                 "suggested_action": action
            })
        
    ALERTS_DATA.extend(new_alerts)
    
    # ── Auto-block Critical IPs → Threat Intel ─────────────────────────────
    auto_blocked = _auto_block_critical_ips(new_alerts)
    
    # ── Send to RAG Vector DB ──────────────────────────────────────────────
    try:
        from modules.rag_engine import ingest_into_rag
        for _, row in df.iterrows():
            log_entry_for_rag = {
                "timestamp": row.get('simulated_timestamp', pd.Timestamp.now()).strftime('%Y-%m-%d %H:%M:%S') if hasattr(row.get('simulated_timestamp'), 'strftime') else str(row.get('simulated_timestamp')),
                "source_ip": str(row.get('normalized_source_ip', 'Unknown')),
                "raw_log": str(row.get('raw_log', '(Structured Flow Record)'))[:150]
            }
            ingest_into_rag(log_entry_for_rag, new_alerts)
    except Exception as e:
        print(f"RAG ingest error: {e}")
    
    STATS["total_logs_processed"] += 1
    STATS["total_alerts"] = len(ALERTS_DATA)
    STATS["critical"] += sum(1 for a in new_alerts if a['severity'] == 'Critical')
    STATS["high"] += sum(1 for a in new_alerts if a['severity'] == 'High')
    STATS["medium"] += sum(1 for a in new_alerts if a['severity'] == 'Medium')
    STATS["low"] += sum(1 for a in new_alerts if a['severity'] == 'Low')
    
    return jsonify({
        "status": "ingested",
        "alerts_generated": len(new_alerts),
        "auto_blocked_ips": auto_blocked
    })

@app.route('/logs')
def raw_logs():
    return render_template('logs.html', logs=RECENT_LOGS[::-1])

@app.route('/threat-intel')
def threat_intel():
    intel_data = {}
    for alert in ALERTS_DATA:
        ip = alert.get('ip_address', 'Unknown IP')
        if ip != 'Unknown IP':
            if ip not in intel_data:
                intel_data[ip] = {'count': 0, 'types': set(), 'severity': alert.get('severity', 'Low')}
            intel_data[ip]['count'] += 1
            intel_data[ip]['types'].add(alert['attack_type'])
            if intel_data[ip]['count'] > 5:
                intel_data[ip]['severity'] = 'Critical'
                
    
    formatted_intel = []
    for ip, data in intel_data.items():
        formatted_intel.append({
            'ip': ip,
            'count': data['count'],
            'types': ", ".join(data['types']),
            'severity': data['severity'],
            'is_threat': ip in THREAT_IPS,
            'auto_blocked': ip in AUTO_BLOCKED_IPS,
        })
        
    formatted_intel.sort(key=lambda x: x['count'], reverse=True)
    return render_template('threat_intel.html',
                           intel_data=formatted_intel,
                           manual_threats=list(THREAT_IPS - AUTO_BLOCKED_IPS),
                           auto_blocked_ips=list(AUTO_BLOCKED_IPS))

def _sync_threat_ips_to_file():
    os.makedirs('data', exist_ok=True)
    with open('data/threat_ips.txt', 'w') as f:
        for ip in THREAT_IPS:
            f.write(ip + '\n')

def _auto_block_critical_ips(new_alerts: list) -> list:
    """
    Scan new_alerts for Critical-severity entries.
    Any source IP that triggered a Critical alert is automatically:
      1. Added to THREAT_IPS (so future traffic is flagged immediately)
      2. Recorded in AUTO_BLOCKED_IPS for display in Threat Intel
      3. Persisted to data/threat_ips.txt
    Returns a list of newly blocked IPs (for response metadata).
    """
    global THREAT_IPS, AUTO_BLOCKED_IPS
    newly_blocked = []
    for alert in new_alerts:
        if alert.get('severity') == 'Critical':
            ip = alert.get('ip_address', '')
            if ip and ip not in ('Unknown IP', '0', '') and ip not in THREAT_IPS:
                THREAT_IPS.add(ip)
                AUTO_BLOCKED_IPS.add(ip)
                newly_blocked.append(ip)
                print(f"[AUTO-BLOCK] Critical alert triggered — IP {ip} auto-submitted to Threat Intel.")
    if newly_blocked:
        _sync_threat_ips_to_file()
    return newly_blocked

@app.route('/api/threats/add', methods=['POST'])
def add_threat_ip():
    global THREAT_IPS
    data = request.json
    ip = data.get('ip')
    if ip:
        THREAT_IPS.add(ip)
        _sync_threat_ips_to_file()
        return jsonify({"status": "success", "message": f"{ip} marked as an active Threat IP. Future traffic will trigger alerts."})
    return jsonify({"error": "No IP provided"}), 400

@app.route('/api/threats/remove', methods=['POST'])
def remove_threat_ip():
    global THREAT_IPS, AUTO_BLOCKED_IPS
    data = request.json
    ip = data.get('ip')
    if ip and ip in THREAT_IPS:
        THREAT_IPS.remove(ip)
        AUTO_BLOCKED_IPS.discard(ip)   # also clear from auto-block list
        _sync_threat_ips_to_file()
        return jsonify({"status": "success", "message": f"{ip} has been removed from the Active Threats list."})
    return jsonify({"error": "IP not found or not provided"}), 400

@app.route('/api/upload', methods=['POST'])
@require_auth()   # any authenticated user (admin or analyst)
def upload_logs():
    global ALERTS_DATA, STATS, GLOBAL_LOG_ID_COUNTER
    if 'file' not in request.files:
        return jsonify({"error": "No file part"}), 400
        
    file = request.files['file']
    if file.filename == '':
        return jsonify({"error": "No selected file"}), 400
        
    if file:
        filepath = os.path.join('data', 'uploaded_' + file.filename)
        file.save(filepath)
        
        is_raw_text = False
        try:
            df = pd.read_csv(filepath, low_memory=False)
            if len(df.columns) <= 1 and not filepath.endswith('.csv'):
                raise ValueError("Parsed as single column; treating as raw text lines.")
        except Exception:
            try:
                 with open(filepath, 'r', encoding='utf-8') as f:
                     lines = [line.strip() for line in f if line.strip()]
                 df = pd.DataFrame({'raw_log': lines})
                 is_raw_text = True
            except UnicodeDecodeError:
                 try:
                     with open(filepath, 'r', encoding='ISO-8859-1') as f:
                         lines = [line.strip() for line in f if line.strip()]
                     df = pd.DataFrame({'raw_log': lines})
                     is_raw_text = True
                 except Exception as e:
                     return jsonify({"error": str(e)}), 400
            except Exception as e:
                return jsonify({"error": str(e)}), 400
        
        if 'raw_log' not in df.columns:
            df.columns = df.columns.str.strip()
        df.replace([np.inf, -np.inf], np.nan, inplace=True)
        df.fillna(0, inplace=True)
        
        now = pd.Timestamp.now()
        df['simulated_timestamp'] = [now + pd.Timedelta(seconds=i) for i in range(len(df))]
        
        
        from modules.normalizer import normalize_logs
        df = normalize_logs(df, is_raw_text=is_raw_text)
        
        # Calculate starting ID for this batch atomically
        with LOG_ID_LOCK:
            start_id = GLOBAL_LOG_ID_COUNTER + 1
            GLOBAL_LOG_ID_COUNTER += len(df)
        
        # Store Raw Log + append to tamper-evident blockchain
        for i, (_, row) in enumerate(df.iterrows()):
            current_id = start_id + i
            log_entry = {
                "log_id": current_id,
                "timestamp": row.get('simulated_timestamp', pd.Timestamp.now()).strftime('%Y-%m-%d %H:%M:%S') if hasattr(row.get('simulated_timestamp'), 'strftime') else str(row.get('simulated_timestamp')),
                "source_ip": str(row.get('normalized_source_ip', 'Unknown')),
                "log_type": str(row.get('normalized_log_type', 'Unknown')),
                "raw_log": str(row.get('raw_log', '(Structured Flow Record)'))[:150]
            }
            RECENT_LOGS.append(log_entry)
            # Blockchain: seal this log entry into the chain
            append_log_to_chain(LOG_CHAIN, log_entry)
        if len(RECENT_LOGS) > MAX_LOGS:
            del RECENT_LOGS[:-MAX_LOGS]
        
        new_alerts = []
        for i, (_, row) in enumerate(df.iterrows()):
            current_id = start_id + i
            rule_findings = check_rules(row, THREAT_IPS)
            ip_address = row.get('normalized_source_ip', row.get('Source IP', 'Unknown IP'))
            if ip_address == 0 or ip_address == '0':
                ip_address = 'Unknown IP'
            endpoint = str(row.get('normalized_dest_port', row.get('Destination Port', 'Unknown Port')))
            if endpoint == '0' or endpoint == '0.0':
                endpoint = 'Unknown Port'
                
            for alert in rule_findings:
                action = "Investigate flow."
                if "PortScan" in alert['attack_type']: action = "Monitor IP for lateral movement."
                if "DoS" in alert['attack_type']: action = "Enable anti-DDoS mitigation policies."
                new_alerts.append({
                     "timestamp": str(row.get('simulated_timestamp', '')).split('.')[0],
                     "ip_address": ip_address,
                     "log_id": str(current_id),
                     "attack_type": alert['attack_type'],
                     "severity": alert['severity'],
                     "description": alert['description'],
                     "suggested_action": action
                })
            
        ALERTS_DATA.extend(new_alerts)
        
        # ── Auto-block Critical IPs → Threat Intel ─────────────────────────
        auto_blocked = _auto_block_critical_ips(new_alerts)
        
        # ── Send to RAG Vector DB ──────────────────────────────────────────────
        try:
            from modules.rag_engine import ingest_into_rag
            for _, row in df.iterrows():
                log_entry_for_rag = {
                    "timestamp": row.get('simulated_timestamp', pd.Timestamp.now()).strftime('%Y-%m-%d %H:%M:%S') if hasattr(row.get('simulated_timestamp'), 'strftime') else str(row.get('simulated_timestamp')),
                    "source_ip": str(row.get('normalized_source_ip', 'Unknown')),
                    "raw_log": str(row.get('raw_log', '(Structured Flow Record)'))[:150]
                }
                ingest_into_rag(log_entry_for_rag, new_alerts)
        except Exception as e:
            print(f"RAG ingest error: {e}")
        
        STATS["total_logs_processed"] += len(df)
        STATS["total_alerts"] = len(ALERTS_DATA)
        STATS["critical"] += sum(1 for a in new_alerts if a['severity'] == 'Critical')
        STATS["high"] += sum(1 for a in new_alerts if a['severity'] == 'High')
        STATS["medium"] += sum(1 for a in new_alerts if a['severity'] == 'Medium')
        STATS["low"] += sum(1 for a in new_alerts if a['severity'] == 'Low')
        
        return jsonify({
            "message": f"Analyzed {len(df)} incoming flows. Found {len(new_alerts)} incidents.",
            "auto_blocked_ips": auto_blocked
        })

@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    chain_stats = get_chain_stats(LOG_CHAIN)
    return jsonify({
        "alerts": ALERTS_DATA[::-1],
        "stats": STATS,
        "tamper_alert": TAMPER_ALERT_ACTIVE,
        "chain_stats": chain_stats,
        "auto_blocked_count": len(AUTO_BLOCKED_IPS)
    })

@app.route('/api/report/csv', methods=['GET'])
def download_csv_report():
    limit = request.args.get('limit', default=100, type=int)
    
    # Export newest alerts first
    export_data = ALERTS_DATA[::-1]
    if limit > 0:
        export_data = export_data[:limit]
        
    filepath = generate_csv_report('data/alerts_report.csv', export_data)
    return send_file(os.path.abspath(filepath), as_attachment=True)

# ---------------------------------------------------------------------------
# Search  —  requires authentication (admin OR user)
# GET /api/search?q=<term>&severity=<level>&ip=<addr>
# ---------------------------------------------------------------------------
@app.route('/api/search', methods=['GET'])
@require_auth()   # any authenticated user
def search_alerts():
    q        = request.args.get('q', '').strip().lower()
    severity = request.args.get('severity', '').strip()
    ip_filter= request.args.get('ip', '').strip()

    if not q and not severity and not ip_filter:
        return jsonify({"error": "Provide at least one query param: q, severity, or ip"}), 400

    results = []
    for alert in ALERTS_DATA[::-1]:   # newest first
        # IP filter
        if ip_filter and ip_filter not in alert.get('ip_address', ''):
            continue
        # Severity filter (exact, case-insensitive)
        if severity and alert.get('severity', '').lower() != severity.lower():
            continue
        # Free-text search across attack_type + description + ip_address
        if q:
            haystack = ' '.join([
                alert.get('attack_type', ''),
                alert.get('description', ''),
                alert.get('ip_address', ''),
                alert.get('log_id', ''),
            ]).lower()
            if q not in haystack:
                continue
        results.append(alert)

    return jsonify({
        "query": {"q": q, "severity": severity, "ip": ip_filter},
        "total": len(results),
        "results": results[:200]   # cap at 200
    })

# ---------------------------------------------------------------------------
# AI RAG Assistant Endpoint
# ---------------------------------------------------------------------------
@app.route('/api/ask_ai', methods=['POST'])
def ask_ai():
    data = request.json
    question = data.get('question')
    if not question:
        return jsonify({"error": "No question provided"}), 400
        
    try:
        from modules.rag_engine import ask_rag_assistant
        # Optional: could pass chat history to the LLM here, but keeping it simple for now
        answer = ask_rag_assistant(question)
        
        # Save to history
        CHAT_HISTORY.append({"role": "user", "content": question})
        CHAT_HISTORY.append({"role": "ai", "content": answer})
        
        return jsonify({"answer": answer})
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route('/api/chat_history', methods=['GET'])
def get_chat_history():
    return jsonify({"history": CHAT_HISTORY})

@app.route('/api/clear_chat', methods=['POST'])
def clear_chat_history():
    global CHAT_HISTORY
    CHAT_HISTORY = []
    return jsonify({"status": "cleared"})
if __name__ == '__main__':
    os.makedirs('templates', exist_ok=True)
    os.makedirs('static/css', exist_ok=True)
    os.makedirs('static/js', exist_ok=True)
    os.makedirs('data', exist_ok=True)
    

    app.run(host='0.0.0.0', port=5000, debug=True, use_reloader=False)
