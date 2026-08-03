from flask import Flask, request, render_template_string, redirect, session
import logging
from logging.handlers import RotatingFileHandler
import time
import os

app = Flask(__name__)
app.secret_key = 'super_secret_honeypot_key'

HACKER_TEMPLATE = '''
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vansh Global Solutions | {{ title if title else "Portal" }}</title>
    <link href="https://fonts.googleapis.com/css2?family=Outfit:wght@300;400;500;600;700&display=swap" rel="stylesheet">
    <style>
        body {
            background-color: #0f172a;
            background-image: linear-gradient(rgba(30, 45, 50, 0.70), rgba(30,30,50, 0.70)), url('/static/images/corporate_bg.jpg');
            background-size: cover;
            background-position: center;
            background-repeat: no-repeat;
            background-attachment: fixed;
            color: #334155;
            font-family: 'Outfit', -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            display: flex;
            flex-direction: column;
            min-height: 100vh;
            margin: 0;
        }

        .container {
            flex: 1;
            display: flex;
            justify-content: center;
            align-items: center;
            padding: 40px 16px;
        }
        .card {
            background: #ffffff;
            border: 1px solid #e2e8f0;
            border-radius: 12px;
            box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.05), 0 4px 6px -4px rgba(0, 0, 0, 0.05);
            width: 100%;
            max-width: 550px;
            padding: 40px;
            box-sizing: border-box;
        }
        .card-header {
            font-size: 1.1rem;
            font-weight: 700;
            color: #475569;
            margin-bottom: 20px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            text-align: center;
        }
        .content {
            font-size: 1rem;
            line-height: 1.6;
            color: #475569;
        }
        .form-group {
            margin-bottom: 20px;
        }
        label {
            display: block;
            margin-bottom: 8px;
            font-size: 0.875rem;
            font-weight: 600;
            color: #475569;
        }
        input[type="text"],
        input[type="password"] {
            width: 100%;
            padding: 12px 16px;
            background-color: #f8fafc;
            border: 1px solid #cbd5e1;
            color: #334155;
            border-radius: 8px;
            font-size: 1rem;
            outline: none;
            box-sizing: border-box;
            transition: all 0.2s ease;
        }
        input[type="text"]:focus,
        input[type="password"]:focus {
            border-color: #0d9488;
            background-color: #ffffff;
            box-shadow: 0 0 0 3px rgba(13, 148, 136, 0.15);
        }
        input[type="submit"], .btn {
            display: inline-block;
            width: 100%;
            padding: 12px 24px;
            background-color: #0d9488;
            border: none;
            color: #ffffff;
            font-size: 1rem;
            font-weight: 600;
            border-radius: 8px;
            cursor: pointer;
            transition: all 0.2s ease;
            text-align: center;
            box-sizing: border-box;
            text-decoration: none;
            margin-top: 10px;
        }
        input[type="submit"]:hover, .btn:hover {
            background-color: #0f766e;
        }
        .error {
            color: #b91c1c;
            border: 1px solid #fca5a5;
            padding: 12px 16px;
            margin-bottom: 20px;
            border-radius: 8px;
            background-color: #fef2f2;
            font-size: 0.875rem;
            font-weight: 500;
        }

        a {
            color: #0d9488;
            text-decoration: none;
            font-weight: 500;
            transition: color 0.2s ease;
        }
        a:hover {
            color: #0f766e;
            text-decoration: underline;
        }
        ul {
            padding-left: 20px;
            margin: 16px 0;
        }
        li {
            margin-bottom: 12px;
        }
        
        /* Font scaling and layout rules for wide layout */
        .card-wide {
            max-width: 1500px !important;
            min-height: 600px;
            display: flex;
            flex-direction: column;
        }
        .card-wide .card-header {
            font-size: 1.45rem;
        }
        .card-wide .content {
            font-size: 1.15rem;
            flex: 1;
            display: flex;
            flex-direction: column;
            justify-content: space-between;
        }
        .card-wide table {
            font-size: 1.05rem !important;
        }
        .card-wide h3 {
            font-size: 1.35rem !important;
        }
        .card-wide label {
            font-size: 0.95rem;
        }
        .card-wide input[type="text"], .card-wide select {
            font-size: 1rem !important;
        }
        .card-wide .tab-btn {
            font-size: 1.1rem !important;
        }
        
        /* Interactive portal card hover styling */
        .portal-card:hover {
            border-color: #0d9488 !important;
            transform: translateY(-2px);
            box-shadow: 0 8px 16px rgba(13, 148, 136, 0.1) !important;
        }
    </style>
</head>
<body>
    <main class="container">
        <div class="card {% if session.get('authenticated') %}card-wide{% endif %}">
            <div class="brand-logo-container" style="text-align: center; margin-bottom: 28px; border-bottom: 1px solid #e2e8f0; padding-bottom: 20px;">
                <div class="logo-mark" style="width: 48px; height: 48px; background: linear-gradient(135deg, #0d9488, #38bdf8); border-radius: 10px; margin: 0 auto 12px; display: flex; align-items: center; justify-content: center; color: white; font-weight: 800; font-size: 3.5rem; box-shadow: 0 4px 10px rgba(13, 148, 136, 0.3);">V</div>
                <div style="font-size: 1.35rem; font-weight: 800; letter-spacing: 0.5px; color: #0f172a; text-transform: uppercase;">Vansh Global <span style="color: #0d9488;">Solutions</span></div>
                <div style="font-size: 0.8rem; font-weight: 600; color: #64748b; text-transform: uppercase; letter-spacing: 1.5px; margin-top: 4px;">Employee Intranet Portal</div>
            </div>
            <div class="card-header">{{ title if title else "Portal" }}</div>
            <div class="content">
                {% if error %}
                <div class="error">{{ error }}</div>
                {% endif %}
                
                {{ content|safe }}
            </div>
        </div>
    </main>

</body>
</html>
'''
# Configure logging to a file
log_formatter = logging.Formatter('%(message)s')
file_handler = RotatingFileHandler('vuln_access.log', maxBytes=1000000, backupCount=1)
file_handler.setFormatter(log_formatter)
file_handler.setLevel(logging.INFO)

logger = logging.getLogger('access_logger')
logger.setLevel(logging.INFO)
logger.addHandler(file_handler)

@app.before_request
def log_request():
    timestamp = time.strftime('%d/%b/%Y:%H:%M:%S +0000')
    ip = request.remote_addr
    method = request.method
    path = request.full_path if request.full_path != '/?' else request.path

    # Check if IP is blocked by Threat Intel
    if os.path.exists('data/threat_ips.txt'):
        with open('data/threat_ips.txt', 'r') as f:
            blocked_ips = {line.strip() for line in f if line.strip()}
        if ip in blocked_ips:
            # Drop the connection
            logger.info(f'{ip} - - [{timestamp}] "{method} {path} HTTP/1.1" 403 512 THREAT_INTEL_BLOCK')
            content = """
            <h2 style="color: #b91c1c; text-align: center; font-size: 1.5rem; font-weight: 700; margin-top: 20px;">ACCESS PROHIBITED (403)</h2>
            <div style="border: 1px solid #fca5a5; border-radius: 8px; padding: 24px; background-color: #fef2f2; margin-top: 20px; font-size: 0.95rem; line-height: 1.6;">
                <p style="margin: 0 0 12px 0; color: #b91c1c; font-weight: 600;">Your connection attempt has been blocked by our Automated Security System.</p>
                <p style="margin: 0 0 12px 0; color: #7f1d1d;"><strong>Reason:</strong> Your IP address has been flagged for activities violating Vansh Global Solutions network security policies.</p>
                <p style="margin: 0; color: #991b1b; font-size: 0.85rem;">All connection attempts are logged and monitored by the Network Security Team.</p>
            </div>
            """
            return render_template_string(HACKER_TEMPLATE, title="ACCESS DENIED", content=content), 403

    # Base log line
    log_line = f'{ip} - - [{timestamp}] "{method} {path} HTTP/1.1" 200 512'

    
    if method == 'POST' and request.form:
        form_data = ' | '.join([f'{k}={v}' for k, v in request.form.items()])
        log_line += f' POSTDATA=[{form_data}]'

    logger.info(log_line)

@app.route('/')
def home():
    return redirect('/login')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'GET':
        session.clear() 
        
    error = None
    if request.method == 'POST':
        user = request.form.get('user')
        pwd = request.form.get('pass')
        if user == 'vansh' and pwd == 'admin':
            session['authenticated'] = True
            session['role'] = 'admin'
            return redirect('/admin')
        elif user == 'virat' and pwd == 'kohli':
            session['authenticated'] = True
            session['role'] = 'user'
            return redirect('/portal')
        elif user == 'rohit' and pwd == 'sharma':
            session['authenticated'] = True
            session['role'] = 'user'
            return redirect('/portal')
        elif user == 'rajat' and pwd == 'patidar':
            session['authenticated'] = True
            session['role'] = 'user'
            return redirect('/portal')
        else:
            logger.info(f"{request.remote_addr} - - [{time.strftime('%d/%b/%Y:%H:%M:%S +0000')}] \"POST /login HTTP/1.1\" 401 512 (FAILED LOGIN)")
            error = "ACCESS DENIED. INVALID CREDENTIALS."
    
    content = '''
        <p>Please enter your corporate credentials to authenticate.</p>
        <form method="POST">
            <div class="form-group">
                <label for="user">Username</label>
                <input type="text" id="user" name="user" placeholder="e.g. employee" autocomplete="off" required>
            </div>
            <div class="form-group">
                <label for="pass">Password</label>
                <input type="password" id="pass" name="pass" placeholder="••••••••" required>
            </div>
            <input type="submit" value="Sign In">
        </form>
    '''
    return render_template_string(HACKER_TEMPLATE, title="RESTRICTED AREA", content=content, error=error)

@app.route('/portal')
def portal():
    if not session.get('authenticated') or session.get('role') not in ['user', 'admin']:
        return redirect('/login')
        
    content = """
    <p style="margin-bottom: 25px; color: #475569;">Welcome to the Vansh Global Solutions employee portal. You have successfully authenticated with basic operational privileges.</p>
    
    <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(320px, 1fr)); gap: 24px; margin-bottom: 30px; flex: 1;">
        <!-- Card 1: Search -->
        <a href="/search" class="portal-card" style="display: flex; flex-direction: column; padding: 25px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; text-decoration: none; color: inherit; transition: all 0.3s ease; box-sizing: border-box;">
            <div style="width: 50px; height: 50px; background: #ccfbf1; border-radius: 8px; display: flex; align-items: center; justify-content: center; color: #0d9488; font-size: 1.5rem; margin-bottom: 20px; font-weight: bold;">🔍</div>
            <h3 style="margin: 0 0 10px 0; color: #0f172a; font-size: 1.25rem; font-weight: 600;">Employee Directory Search</h3>
            <p style="margin: 0 0 20px 0; color: #64748b; font-size: 0.95rem; line-height: 1.5; flex-grow: 1;">Access the company-wide directory, filter employees by department, and view verified contact information.</p>
            <div style="display: inline-flex; align-items: center; color: #0d9488; font-weight: 600; font-size: 0.95rem; margin-top: auto;">
                Open Directory <span style="margin-left: 6px; transition: transform 0.2s;">→</span>
            </div>
        </a>
        
        <!-- Card 2: Upload -->
        <a href="/upload" class="portal-card" style="display: flex; flex-direction: column; padding: 25px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 10px; text-decoration: none; color: inherit; transition: all 0.3s ease; box-sizing: border-box;">
            <div style="width: 50px; height: 50px; background: #e0f2fe; border-radius: 8px; display: flex; align-items: center; justify-content: center; color: #0284c7; font-size: 1.5rem; margin-bottom: 20px; font-weight: bold;">📤</div>
            <h3 style="margin: 0 0 10px 0; color: #0f172a; font-size: 1.25rem; font-weight: 600;">Asset & Document Upload</h3>
            <p style="margin: 0 0 20px 0; color: #64748b; font-size: 0.95rem; line-height: 1.5; flex-grow: 1;">Securely upload employee portraits, identification documents, and profile assets directly to VGS servers.</p>
            <div style="display: inline-flex; align-items: center; color: #0284c7; font-weight: 600; font-size: 0.95rem; margin-top: auto;">
                Open Upload Tool <span style="margin-left: 6px; transition: transform 0.2s;">→</span>
            </div>
        </a>
    </div>
    
    <div style="border-top: 1px solid #e2e8f0; padding-top: 20px; display: flex; justify-content: space-between; align-items: center; margin-top: auto;">
        <a href="/logout" style="padding: 10px 20px; background-color: #b91c1c; color: white; text-decoration: none; font-weight: 600; border-radius: 6px; font-size: 0.95rem; transition: background 0.2s; box-sizing: border-box;">Log Out Session</a>
    </div>
    """
    return render_template_string(HACKER_TEMPLATE, title="EMPLOYEE PORTAL", content=content)

# ── Honeypot Access Management Mock Database ────────────────────────────────
MOCK_USERS = [
    {"username": "Vansh", "role": "admin", "status": "Active"},
    {"username": "Virat", "role": "user", "status": "Active"},
    {"username": "Rohit", "role": "user", "status": "Active"},
    {"username": "Rajat", "role": "user", "status": "Active"},
]

MOCK_API_KEYS = [
    {"name": "Slack Alert Webhook", "key_id": "vgs_slack_notify", "value": "vgs_slack_alert_token_f932ea8910b", "masked": "vgs_slack_alert_token_••••••••••••"},
    {"name": "Primary Database Sync", "key_id": "vgs_db_sync", "value": "vgs_db_sync_conn_string_893278dfac90", "masked": "vgs_db_sync_conn_string_••••••••••••"},
    {"name": "Gateway Production", "key_id": "vgs_stripe_gateway", "value": "vgs_stripe_live_8f93ea8cba1290", "masked": "vgs_stripe_live_••••••••••••"}
]

@app.route('/admin')
def admin_dashboard():
    if not session.get('authenticated') or session.get('role') != 'admin':
        return redirect('/login')
        
    logger.info(f"{request.remote_addr} - - [{time.strftime('%d/%b/%Y:%H:%M:%S +0000')}] \"GET /admin HTTP/1.1\" 200 512 (HONEYPOT ACCESSED)")
    
    rows_html = ""
    for r in EMPLOYEES_DB:
        rows_html += f'''
        <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 10px 4px; font-weight: 500; color: #0f172a;">{r['name']}</td>
            <td style="padding: 10px 4px;">{r['dept']}</td>
            <td style="padding: 10px 4px; font-size: 0.85rem; line-height: 1.4;">
                <div>{r['email']}</div>
                <div style="color: #64748b;">{r['phone']}</div>
            </td>
        </tr>
        '''

    users_html = ""
    for u in MOCK_USERS:
        status_color = "#0d9488" if u['status'] == "Active" else "#b91c1c"
        toggle_label = "Disable" if u['status'] == "Active" else "Enable"
        toggle_btn_color = "#f8fafc" if u['status'] == "Active" else "#fee2e2"
        toggle_text_color = "#334155" if u['status'] == "Active" else "#b91c1c"
        
        users_html += f'''
        <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 10px 4px; font-weight: 500; color: #0f172a;">{u['username']}</td>
            <td style="padding: 10px 4px;">{u['role'].upper()}</td>
            <td style="padding: 10px 4px;"><span style="color: {status_color}; font-weight: 600; font-size: 0.85rem;">{u['status']}</span></td>
            <td style="padding: 10px 4px;">
                <button onclick="resetPassword('{u['username']}')" style="padding: 4px 8px; font-size: 0.75rem; background-color: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; border-radius: 4px; cursor: pointer; font-weight: 500; margin-right: 4px; font-family: inherit;">Reset Pwd</button>
                <button onclick="toggleUserStatus('{u['username']}')" style="padding: 4px 8px; font-size: 0.75rem; background-color: {toggle_btn_color}; color: {toggle_text_color}; border: 1px solid #cbd5e1; border-radius: 4px; cursor: pointer; font-weight: 500; font-family: inherit;">{toggle_label}</button>
            </td>
        </tr>
        '''

    api_html = ""
    for k in MOCK_API_KEYS:
        api_html += f'''
        <tr style="border-bottom: 1px solid #e2e8f0;">
            <td style="padding: 12px 4px; font-weight: 500; color: #0f172a;">{k['name']}</td>
            <td style="padding: 12px 4px; font-family: monospace; font-size: 0.9rem; color: #475569;"><span id="key-val-{k['key_id']}">{k['masked']}</span></td>
            <td style="padding: 12px 4px; text-align: right;">
                <button onclick="revealKey('{k['key_id']}', 'key-val-{k['key_id']}')" style="padding: 4px 8px; font-size: 0.75rem; background-color: #f1f5f9; color: #0d9488; border: 1px solid #cbd5e1; border-radius: 4px; cursor: pointer; font-weight: 600; margin-right: 4px; font-family: inherit;">Reveal</button>
            </td>
        </tr>
        '''

    content = f"""
    <p style="color: #0d9488; font-weight: bold; font-size: 1.1em; margin-bottom: 15px;">Authentication Successful</p>
    
    <div style="display: flex; gap: 8px; border-bottom: 2px solid #e2e8f0; margin-bottom: 25px;">
        <button class="tab-btn active" id="btn-projects" onclick="switchTab('projects-tab', this)" style="padding: 10px 16px; border: none; background: none; font-weight: 600; color: #0d9488; border-bottom: 2px solid #0d9488; cursor: pointer; transition: all 0.2s; font-family: inherit; font-size: 0.95rem;">Projects & Employees</button>
        <button class="tab-btn" id="btn-users" onclick="switchTab('users-tab', this)" style="padding: 10px 16px; border: none; background: none; font-weight: 600; color: #64748b; border-bottom: 2px solid transparent; cursor: pointer; transition: all 0.2s; font-family: inherit; font-size: 0.95rem;">User Accounts</button>
        <button class="tab-btn" id="btn-api" onclick="switchTab('api-tab', this)" style="padding: 10px 16px; border: none; background: none; font-weight: 600; color: #64748b; border-bottom: 2px solid transparent; cursor: pointer; transition: all 0.2s; font-family: inherit; font-size: 0.95rem;">API & Integrations</button>
    </div>

    <!-- TAB 1: PROJECTS & EMPLOYEES -->
    <div id="projects-tab" class="tab-content" style="display: block;">
        <div style="border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px; background-color: #f8fafc; margin-bottom: 25px;">
            <h3 style="margin-top: 0; color: #0f172a; font-size: 1.15rem;">Project: BTech PS3</h3>
            <p style="margin: 8px 0;"><strong>Status:</strong> <span style="color: #0f172a; font-weight: 600;">Confidential</span></p>
            <p style="margin: 8px 0; font-size: 0.9rem; color: #b91c1c;">Notice: This content is classified. Unauthorized access has been logged.</p>
        </div>
        
        <h3 style="margin-top: 0; color: #0f172a; font-size: 1.1rem; margin-bottom: 12px;">Employee Directory</h3>
        <table style="width: 100%; border-collapse: collapse; font-size: 0.9rem; color: #475569; text-align: left;">
            <thead>
                <tr style="border-bottom: 2px solid #cbd5e1; color: #1e293b; font-weight: 600;">
                    <th style="padding: 8px 4px;">Name</th>
                    <th style="padding: 8px 4px;">Department</th>
                    <th style="padding: 8px 4px;">Contact Info</th>
                </tr>
            </thead>
            <tbody>
                {rows_html}
            </tbody>
        </table>
    </div>

    <!-- TAB 2: USER ACCESS CONTROL -->
    <div id="users-tab" class="tab-content" style="display: none;">
        <h3 style="margin-top: 0; color: #0f172a; font-size: 1.1rem; margin-bottom: 12px;">Active Intranet User Accounts</h3>
        <table style="width: 100%; border-collapse: collapse; font-size: 0.9rem; color: #475569; text-align: left;">
            <thead>
                <tr style="border-bottom: 2px solid #cbd5e1; color: #1e293b; font-weight: 600;">
                    <th style="padding: 8px 4px;">Username</th>
                    <th style="padding: 8px 4px;">Access Role</th>
                    <th style="padding: 8px 4px;">Account Status</th>
                    <th style="padding: 8px 4px;">Actions</th>
                </tr>
            </thead>
            <tbody>
                {users_html}
            </tbody>
        </table>
        
        <div style="margin-top: 25px; border-top: 1px solid #e2e8f0; padding-top: 20px;">
            <h3 style="margin-top: 0; color: #0f172a; font-size: 1.1rem; margin-bottom: 12px;">Create New User Account</h3>
            <form action="/admin/create-user" method="POST" style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px;">
                <div style="display: flex; gap: 16px; flex-wrap: wrap;">
                    <div style="flex: 1; min-width: 200px;">
                        <label for="new_username" style="display: block; margin-bottom: 6px; font-size: 0.85rem; font-weight: 600; color: #475569;">Username</label>
                        <input type="text" id="new_username" name="username" placeholder="e.g. sachin.t" style="width: 100%; padding: 8px 12px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 0.9rem; box-sizing: border-box; font-family: inherit;" required autocomplete="off">
                    </div>
                    <div style="flex: 1; min-width: 200px;">
                        <label for="new_role" style="display: block; margin-bottom: 6px; font-size: 0.85rem; font-weight: 600; color: #475569;">Role</label>
                        <select id="new_role" name="role" style="width: 100%; padding: 8px 12px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 0.9rem; background-color: white; box-sizing: border-box; height: 38px; font-family: inherit;">
                            <option value="user">User (Basic privileges)</option>
                            <option value="admin">Administrator</option>
                        </select>
                    </div>
                </div>
                <input type="submit" value="Provision Account" style="margin-top: 15px; width: auto; padding: 8px 20px; font-size: 0.9rem; background-color: #0d9488; color: white; border: none; border-radius: 6px; font-weight: 600; cursor: pointer; font-family: inherit;">
            </form>
        </div>
    </div>

    <!-- TAB 3: API & INTEGRATIONS -->
    <div id="api-tab" class="tab-content" style="display: none;">
        <h3 style="margin-top: 0; color: #0f172a; font-size: 1.1rem; margin-bottom: 12px;">System Integration API Tokens</h3>
        <p style="font-size: 0.85rem; color: #64748b; margin-top: 0; margin-bottom: 15px;">API keys permit automated script requests. Safeguard these tokens at all times.</p>
        <table style="width: 100%; border-collapse: collapse; font-size: 0.9rem; color: #475569; text-align: left;">
            <thead>
                <tr style="border-bottom: 2px solid #cbd5e1; color: #1e293b; font-weight: 600;">
                    <th style="padding: 8px 4px;">Integration Name</th>
                    <th style="padding: 8px 4px;">Integration Token</th>
                    <th style="padding: 8px 4px; text-align: right;">Actions</th>
                </tr>
            </thead>
            <tbody>
                {api_html}
            </tbody>
        </table>

        <div style="margin-top: 25px; border-top: 1px solid #e2e8f0; padding-top: 20px;">
            <h3 style="margin-top: 0; color: #0f172a; font-size: 1.1rem; margin-bottom: 12px;">Register New API Integration</h3>
            <form action="/admin/generate-api-key" method="POST" style="background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px;">
                <div style="display: flex; gap: 16px; flex-wrap: wrap;">
                    <div style="flex: 1; min-width: 200px;">
                        <label for="integration_name" style="display: block; margin-bottom: 6px; font-size: 0.85rem; font-weight: 600; color: #475569;">Integration Name</label>
                        <input type="text" id="integration_name" name="name" placeholder="e.g. Jira Sync Service" style="width: 100%; padding: 8px 12px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 0.9rem; box-sizing: border-box; font-family: inherit;" required autocomplete="off">
                    </div>
                    <div style="flex: 1; min-width: 200px;">
                        <label for="integration_id" style="display: block; margin-bottom: 6px; font-size: 0.85rem; font-weight: 600; color: #475569;">Key Identifier</label>
                        <input type="text" id="integration_id" name="key_id" placeholder="e.g. vgs_jira_sync" style="width: 100%; padding: 8px 12px; border: 1px solid #cbd5e1; border-radius: 6px; font-size: 0.9rem; box-sizing: border-box; font-family: inherit;" required autocomplete="off">
                    </div>
                </div>
                <input type="submit" value="Generate API Token" style="margin-top: 15px; width: auto; padding: 8px 20px; font-size: 0.9rem; background-color: #0d9488; color: white; border: none; border-radius: 6px; font-weight: 600; cursor: pointer; font-family: inherit;">
            </form>
        </div>
    </div>
    
    <a href="/logout" class="btn" style="margin-top: 25px; background-color: #b91c1c;">Log Out Session</a>

    <!-- Notification Toast Widget -->
    <div id="toast-notif" style="display: none; position: fixed; bottom: 20px; right: 20px; background-color: #0f172a; color: #fff; padding: 12px 24px; border-radius: 8px; font-weight: 500; font-size: 0.9rem; box-shadow: 0 4px 12px rgba(0,0,0,0.15); z-index: 10000; font-family: sans-serif;"></div>
    
    <script>
    function switchTab(tabId, btn) {{
        var contents = document.getElementsByClassName('tab-content');
        for (var i = 0; i < contents.length; i++) {{
            contents[i].style.display = 'none';
        }}
        var buttons = document.getElementsByClassName('tab-btn');
        for (var i = 0; i < buttons.length; i++) {{
            buttons[i].classList.remove('active');
            buttons[i].style.color = '#64748b';
            buttons[i].style.borderBottomColor = 'transparent';
        }}
        document.getElementById(tabId).style.display = 'block';
        btn.classList.add('active');
        btn.style.color = '#0d9488';
        btn.style.borderBottomColor = '#0d9488';
        
        // Save tab in session storage to keep it active across reloads
        sessionStorage.setItem('active_admin_tab', tabId);
    }}
    
    // Restore active tab on load
    window.addEventListener('DOMContentLoaded', (event) => {{
        var activeTab = sessionStorage.getItem('active_admin_tab');
        if (activeTab) {{
            var btnId = 'btn-projects';
            if (activeTab === 'users-tab') btnId = 'btn-users';
            if (activeTab === 'api-tab') btnId = 'btn-api';
            var btn = document.getElementById(btnId);
            if (btn) switchTab(activeTab, btn);
        }}
    }});

    function showToast(msg, isError = false) {{
        var toast = document.getElementById('toast-notif');
        toast.innerText = msg;
        toast.style.backgroundColor = isError ? '#b91c1c' : '#0d9488';
        toast.style.display = 'block';
        setTimeout(function() {{
            toast.style.display = 'none';
        }}, 4000);
    }}

    function resetPassword(username) {{
        fetch('/admin/reset-password', {{
            method: 'POST',
            headers: {{
                'Content-Type': 'application/x-www-form-urlencoded'
            }},
            body: 'username=' + encodeURIComponent(username)
        }})
        .then(response => response.json())
        .then(data => {{
            if (data.success) {{
                showToast(data.message);
            }} else {{
                showToast("Failed to reset password.", true);
            }}
        }})
        .catch(err => {{
            showToast("Error processing request.", true);
        }});
    }}

    function toggleUserStatus(username) {{
        fetch('/admin/toggle-user-status', {{
            method: 'POST',
            headers: {{
                'Content-Type': 'application/x-www-form-urlencoded'
            }},
            body: 'username=' + encodeURIComponent(username)
        }})
        .then(response => response.json())
        .then(data => {{
            if (data.success) {{
                showToast(data.message);
                setTimeout(function() {{ window.location.reload(); }}, 1500);
            }} else {{
                showToast("Failed to update status.", true);
            }}
        }})
        .catch(err => {{
            showToast("Error processing request.", true);
        }});
    }}

    function revealKey(keyId, spanId) {{
        fetch('/admin/reveal-api-key', {{
            method: 'POST',
            headers: {{
                'Content-Type': 'application/x-www-form-urlencoded'
            }},
            body: 'key_id=' + encodeURIComponent(keyId)
        }})
        .then(response => response.json())
        .then(data => {{
            if (data.success) {{
                document.getElementById(spanId).innerText = data.value;
                showToast("API Key revealed successfully.");
            }} else {{
                showToast("Failed to reveal key.", true);
            }}
        }})
        .catch(err => {{
            showToast("Error processing request.", true);
        }});
    }}
    </script>
    """
    return render_template_string(HACKER_TEMPLATE, title="ADMINISTRATOR ACCESS", content=content)

@app.route('/admin/reset-password', methods=['POST'])
def admin_reset_password():
    if not session.get('authenticated') or session.get('role') != 'admin':
        return {"success": False, "error": "Unauthorized"}, 403
    username = request.form.get('username')
    logger.info(f"{request.remote_addr} - - [{time.strftime('%d/%b/%Y:%H:%M:%S +0000')}] \"POST /admin/reset-password HTTP/1.1\" 200 512 PASSWORD_RESET_ATTEMPT=[target_user={username}]")
    return {"success": True, "message": f"Password reset link successfully dispatched to {username}@vanshglobal.com."}

@app.route('/admin/toggle-user-status', methods=['POST'])
def admin_toggle_user_status():
    if not session.get('authenticated') or session.get('role') != 'admin':
        return {"success": False, "error": "Unauthorized"}, 403
    username = request.form.get('username')
    for u in MOCK_USERS:
        if u['username'] == username:
            u['status'] = "Disabled" if u['status'] == "Active" else "Active"
            break
    logger.info(f"{request.remote_addr} - - [{time.strftime('%d/%b/%Y:%H:%M:%S +0000')}] \"POST /admin/toggle-user-status HTTP/1.1\" 200 512 USER_STATUS_TOGGLE=[target_user={username}]")
    return {"success": True, "message": f"Account status for {username} updated successfully."}

@app.route('/admin/create-user', methods=['POST'])
def admin_create_user():
    if not session.get('authenticated') or session.get('role') != 'admin':
        return redirect('/login')
    username = request.form.get('username', '').strip()
    role = request.form.get('role', 'user').strip()
    if username:
        if not any(u['username'] == username for u in MOCK_USERS):
            MOCK_USERS.append({"username": username, "role": role, "status": "Active"})
        logger.info(f"{request.remote_addr} - - [{time.strftime('%d/%b/%Y:%H:%M:%S +0000')}] \"POST /admin/create-user HTTP/1.1\" 200 512 USER_CREATION_ATTEMPT=[new_user={username}, role={role}]")
    return redirect('/admin')

@app.route('/admin/reveal-api-key', methods=['POST'])
def admin_reveal_api_key():
    if not session.get('authenticated') or session.get('role') != 'admin':
        return {"success": False, "error": "Unauthorized"}, 403
    key_id = request.form.get('key_id')
    key_val = "Key not found"
    for k in MOCK_API_KEYS:
        if k['key_id'] == key_id:
            key_val = k['value']
            break
    logger.info(f"{request.remote_addr} - - [{time.strftime('%d/%b/%Y:%H:%M:%S +0000')}] \"POST /admin/reveal-api-key HTTP/1.1\" 200 512 API_KEY_REVEAL_ATTEMPT=[key_id={key_id}]")
    return {"success": True, "value": key_val}

@app.route('/admin/generate-api-key', methods=['POST'])
def admin_generate_api_key():
    if not session.get('authenticated') or session.get('role') != 'admin':
        return redirect('/login')
    name = request.form.get('name', '').strip()
    key_id = request.form.get('key_id', '').strip()
    if name and key_id:
        import uuid
        new_val = f"{key_id}_live_{uuid.uuid4().hex[:12]}"
        masked_val = f"{key_id}_live_••••••••••••"
        if not any(k['key_id'] == key_id for k in MOCK_API_KEYS):
            MOCK_API_KEYS.append({"name": name, "key_id": key_id, "value": new_val, "masked": masked_val})
        logger.info(f"{request.remote_addr} - - [{time.strftime('%d/%b/%Y:%H:%M:%S +0000')}] \"POST /admin/generate-api-key HTTP/1.1\" 200 512 API_KEY_GENERATION_ATTEMPT=[key_id={key_id}, name={name}]")
    return redirect('/admin')

EMPLOYEES_DB = [
    {"name": "Virat Kohli", "dept": "General Manager", "email": "virat.k@vanshglobal.com", "phone": "9350029552"},
    {"name": "Rohit Sharma", "dept": "Logistics & Supply Operations", "email": "rohit.s@vanshglobal.com", "phone": "9350029553"},
    {"name": "Rajat Patidar", "dept": "Human Resources Recruitment", "email": "rajat.p@vanshglobal.com", "phone": "9350029554"},
    {"name": "David Miller", "dept": "Corporate Finance & Billing", "email": "david.m@vanshglobal.com", "phone": "9350029555"},
    {"name": "Vikram Singh", "dept": "Global Support Operations", "email": "vikram.s@vanshglobal.com", "phone": "9350029556"},
    {"name": "Ananya Patel", "dept": "Global Support Operations", "email": "ananya.p@vanshglobal.com", "phone": "9350029557"},
    {"name": "Prashant Yadav", "dept": "Security Guard", "email": "prashant.y@vanshglobal.com", "phone": "9350029557"},
    {"name": "Dinesh Kartik", "dept": "Talent Acquisition", "email": "dinesh.k@vanshglobal.com", "phone": "9350029558"},
    {"name": "Anshul Bharadwaj", "dept": "Security Supervisor", "email": "anshul.b@vanshglobal.com", "phone": "9350029559"}

]

@app.route('/search')
def search():
    if not session.get('authenticated'):
        return redirect('/login')
        
    query = request.args.get('q', '').strip()
    
    # Modern and beautiful search layout
    content = f'''
        <p style="color: #475569; margin-bottom: 20px;">Use the corporate search directory to locate employee branches, departments, and contact information.</p>
        <form method="GET" action="/search" style="display: flex; gap: 12px; margin-bottom: 25px; background-color: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 20px; box-sizing: border-box;">
            <div class="form-group" style="flex: 1; margin-bottom: 0;">
                <label for="q" style="display: none;">Search Directory</label>
                <input type="text" id="q" name="q" value="{query}" placeholder="Search by name, role, or department (e.g. Finance)" autocomplete="off" style="width: 100%; box-sizing: border-box; height: 42px; font-family: inherit;" required>
            </div>
            <input type="submit" value="Search Directory" style="width: auto; margin-top: 0; background-color: #0d9488; color: white; padding: 0 24px; font-weight: 600; border-radius: 8px; cursor: pointer; height: 42px; font-family: inherit;">
        </form>
    '''
    
    if query:
        timestamp = time.strftime('%d/%b/%Y:%H:%M:%S +0000')
        logger.info(f"{request.remote_addr} - - [{timestamp}] \"GET /search?q={query} HTTP/1.1\" 200 512 SEARCH_QUERY=[{query}]")
        
        # Filter results
        results = [e for e in EMPLOYEES_DB if query.lower() in e["name"].lower() or query.lower() in e["dept"].lower()]
        
        if results:
            rows_html = ""
            for r in results:
                rows_html += f'''
                <tr style="border-bottom: 1px solid #e2e8f0;">
                    <td style="padding: 12px 4px; font-weight: 500; color: #0f172a;">{r['name']}</td>
                    <td style="padding: 12px 4px;">{r['dept']}</td>
                    <td style="padding: 12px 4px; font-size: 0.85rem; line-height: 1.4;">
                        <div style="font-weight: 500; color: #334155;">{r['email']}</div>
                        <div style="color: #64748b; margin-top: 2px;">{r['phone']}</div>
                    </td>
                </tr>
                '''
            
            content += f'''
            <div style="margin-top: 20px; border-top: 1px solid #e2e8f0; padding-top: 20px; text-align: left; flex: 1;">
                <p style="font-weight: 600; margin-bottom: 16px; color: #334155;">Search Results for: <strong style="color: #0d9488;">"{query}"</strong></p>
                <table style="width: 100%; border-collapse: collapse; font-size: 0.9rem; color: #475569;">
                    <thead>
                        <tr style="border-bottom: 2px solid #cbd5e1; text-align: left; color: #1e293b; font-weight: 600;">
                            <th style="padding: 8px 4px;">Name</th>
                            <th style="padding: 8px 4px;">Department</th>
                            <th style="padding: 8px 4px;">Contact Info</th>
                        </tr>
                    </thead>
                    <tbody>
                        {rows_html}
                    </tbody>
                </table>
            </div>
            '''
        else:
            content += f'''
            <div style="margin-top: 20px; border-top: 1px solid #e2e8f0; padding-top: 20px; text-align: center; color: #64748b; padding-bottom: 40px; flex: 1;">
                <div style="font-size: 2.5rem; margin-bottom: 10px;">📭</div>
                <p style="margin: 0; font-weight: 500;">0 records found matching criteria in database.</p>
                <p style="font-size: 0.85rem; margin: 4px 0 0 0; color: #94a3b8;">Try checking the spelling or query another keyword.</p>
            </div>
            '''
    else:
        content += '<div style="flex: 1;"></div>'
    
    content += '<a href="/portal" class="btn" style="margin-top: 30px; background-color: #475569; width: auto; align-self: flex-start; padding: 10px 24px; font-weight: 600; box-sizing: border-box;">Return to Portal</a>'
    return render_template_string(HACKER_TEMPLATE, title="DATABASE QUERY", content=content)

@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if not session.get('authenticated'):
        return redirect('/login')
        
    error = None
    msg = None
    if request.method == 'POST':
        file = request.files.get('file')
        if file and file.filename:
            # Log the uploaded file 
            timestamp = time.strftime('%d/%b/%Y:%H:%M:%S +0000')
            logger.info(f'{request.remote_addr} - - [{timestamp}] "POST /upload HTTP/1.1" 200 512 UPLOADED_FILE=[{file.filename}]')
            msg = f"FILE '{file.filename}' ACCEPTED FOR PROCESSING."
        else:
            error = "NO FILE PROVIDED."

    # Modern drag and drop card component
    content = f'''
        <p style="color: #475569; margin-bottom: 25px;">Authorized personnel can upload profile portraits, photo identifications, and credential files directly to company directories.</p>
        
        {f'<div style="color: #0d9488; font-weight: 600; margin-bottom: 20px; background-color: #f0fdf4; border: 1px solid #bbf7d0; border-radius: 6px; padding: 12px 16px; font-size: 0.95rem;">✓ {msg}</div>' if msg else ''}
        
        <form method="POST" enctype="multipart/form-data" style="flex: 1; display: flex; flex-direction: column; justify-content: space-between; gap: 20px;">
            <div class="form-group" style="background-color: #f8fafc; border: 2px dashed #cbd5e1; border-radius: 12px; padding: 50px 20px; text-align: center; cursor: pointer; transition: border-color 0.2s;" ondragover="this.style.borderColor=\'#0d9488\'" ondragleave="this.style.borderColor=\'#cbd5e1\'">
                <div style="font-size: 3rem; margin-bottom: 15px;">📁</div>
                <label for="file" style="cursor: pointer; font-weight: 600; color: #0d9488; font-size: 1.15rem; display: block; margin-bottom: 8px;">Select profile image or drag it here</label>
                <span style="font-size: 0.85rem; color: #64748b; display: block; margin-bottom: 20px;">Supported formats: JPG, JPEG, PNG (Max 5MB)</span>
                <input type="file" id="file" name="file" style="opacity: 0; position: absolute; width: 0.1px; height: 0.1px;" onchange="document.getElementById(\'file-chosen-text\').innerText = this.files[0] ? this.files[0].name : \'No file selected\'">
                <div id="file-chosen-text" style="font-weight: 600; color: #334155; font-size: 0.95rem; background-color: #e2e8f0; display: inline-block; padding: 6px 12px; border-radius: 6px;">No file selected</div>
            </div>
            <input type="submit" value="Upload & Process Asset" style="background-color: #0d9488; color: white; border: none; padding: 12px 28px; font-weight: 600; border-radius: 8px; cursor: pointer; width: auto; font-family: inherit; font-size: 1rem; align-self: flex-start; box-sizing: border-box;">
        </form>
        
        <div style="margin-top: 30px; border-top: 1px solid #e2e8f0; padding-top: 20px; width: 100%;">
            <a href="/portal" class="btn" style="background-color: #475569; width: auto; align-self: flex-start; padding: 10px 24px; font-weight: 600; box-sizing: border-box;">Return to Portal</a>
        </div>
    '''
    return render_template_string(HACKER_TEMPLATE, title="FILE UPLOAD", content=content, error=error)

@app.route('/logout')
def logout():
    session.clear()
    return redirect('/')

if __name__ == '__main__':
    
    print("Vulnerable Target Server initializing on port 8888...")
    print("All HTTP traffic will be logged to vuln_access.log\n")
    
    import logging as flask_logging
    flask_logging.getLogger('werkzeug').setLevel(flask_logging.ERROR)
    
    app.run(host='0.0.0.0', port=8888, debug=True)
