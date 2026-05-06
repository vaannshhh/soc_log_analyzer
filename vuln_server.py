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
    <title>SECURE TERMINAL{{ " | " + title if title else "" }}</title>
    <style>
        body {
            background-color: #0c0c0c;
            color: #00ff00;
            font-family: 'Courier New', Courier, monospace;
            display: flex;
            justify-content: center;
            align-items: center;
            flex-direction: column;
            min-height: 100vh;
            margin: 0;
            overflow: hidden;
            text-shadow: 0 0 5px #00ff00;
        }
        #matrix {
            position: fixed;
            top: 0; left: 0; right: 0; bottom: 0;
            width: 100vw;
            height: 100vh;
            z-index: 1;
            pointer-events: none;
        }
        .scanlines {
            position: fixed;
            top: 0; left: 0; right: 0; bottom: 0;
            background: linear-gradient(rgba(18, 16, 16, 0) 50%, rgba(0, 0, 0, 0.25) 50%), linear-gradient(90deg, rgba(255, 0, 0, 0.06), rgba(0, 255, 0, 0.02), rgba(0, 0, 255, 0.06));
            background-size: 100% 2px, 3px 100%;
            z-index: 10;
            pointer-events: none;
        }
        .terminal {
            background-color: rgba(0, 0, 0, 0.8);
            border: 1px solid #00ff00;
            box-shadow: 0 0 15px rgba(0, 255, 0, 0.5);
            padding: 40px;
            border-radius: 5px;
            width: 500px;
            max-width: 90vw;
            position: relative;
            z-index: 20;
        }
        .header {
            font-size: 24px;
            font-weight: bold;
            text-align: center;
            margin-bottom: 30px;
            text-transform: uppercase;
            letter-spacing: 2px;
            border-bottom: 1px dashed #00ff00;
            padding-bottom: 10px;
        }
        .content {
            font-size: 16px;
            line-height: 1.5;
            margin-bottom: 20px;
        }
        .form-group {
            margin-bottom: 20px;
        }
        label {
            display: block;
            margin-bottom: 5px;
            font-size: 14px;
        }
        input[type="text"],
        input[type="password"] {
            width: 100%;
            padding: 10px;
            background: transparent;
            border: none;
            border-bottom: 1px solid #00ff00;
            color: #00ff00;
            font-family: 'Courier New', Courier, monospace;
            font-size: 16px;
            outline: none;
            box-sizing: border-box;
            transition: all 0.3s ease;
        }
        input[type="text"]:focus,
        input[type="password"]:focus {
            background-color: rgba(0, 255, 0, 0.1);
            box-shadow: 0 4px 6px -1px rgba(0, 255, 0, 0.1);
        }
        input[type="submit"], .btn {
            display: inline-block;
            width: 100%;
            padding: 12px;
            background-color: transparent;
            border: 1px solid #00ff00;
            color: #00ff00;
            font-family: 'Courier New', Courier, monospace;
            font-size: 18px;
            font-weight: bold;
            cursor: pointer;
            transition: all 0.3s ease;
            text-transform: uppercase;
            margin-top: 10px;
            text-decoration: none;
            text-align: center;
            box-sizing: border-box;
        }
        input[type="submit"]:hover, .btn:hover {
            background-color: #00ff00;
            color: #000;
            box-shadow: 0 0 10px #00ff00;
        }
        .cursor {
            display: inline-block;
            width: 10px;
            height: 20px;
            background-color: #00ff00;
            animation: blink 1s step-end infinite;
            vertical-align: middle;
            margin-left: 5px;
        }
        @keyframes blink {
            0%, 100% { opacity: 1; }
            50% { opacity: 0; }
        }
        .warning {
            color: #ff0000;
            text-shadow: 0 0 5px #ff0000;
            text-align: center;
            font-size: 12px;
            margin-top: 20px;
            opacity: 0.7;
            font-weight: bold;
        }
        .error {
            color: #ff0000;
            border: 1px solid #ff0000;
            padding: 10px;
            margin-bottom: 15px;
            background-color: rgba(255, 0, 0, 0.1);
            text-shadow: none;
        }
        a {
            color: #00ff00;
            text-decoration: none;
            border-bottom: 1px dashed #00ff00;
        }
        a:hover {
            background-color: #00ff00;
            color: #000;
        }
    </style>
</head>
<body>
    <canvas id="matrix"></canvas>
    <div class="scanlines"></div>
    <div class="terminal">
        <div class="header">{{ title if title else "TERMINAL" }}<span class="cursor"></span></div>
        <div class="content">
            {% if error %}
            <div class="error">>> ERROR: {{ error }}</div>
            {% endif %}
            
            {{ content|safe }}
        </div>
        <div class="warning">
            SYSTEM LOGGING ACTIVE: UNAUTHORIZED ACCESS PROHIBITED
        </div>
    </div>
    <script>
        const canvas = document.getElementById('matrix');
        const ctx = canvas.getContext('2d');
        
        let width = window.innerWidth;
        let height = window.innerHeight;
        canvas.width = width;
        canvas.height = height;

        const chars = '01';
        const fontSize = 16;
        let columns = Math.floor(width / fontSize) + 1;

        let drops = [];
        for(let x = 0; x < columns; x++) {
            drops[x] = Math.random() * -100;
        }

        function draw() {
            ctx.fillStyle = 'rgba(12, 12, 12, 0.15)';
            ctx.fillRect(0, 0, width, height);
            
            ctx.fillStyle = '#0F0'; 
            ctx.font = fontSize + 'px "Courier New", Courier, monospace';

            for(let i = 0; i < drops.length; i++) {
                const text = chars.charAt(Math.floor(Math.random() * chars.length));
                if (drops[i] * fontSize >= 0) {
                    ctx.fillText(text, i * fontSize, drops[i] * fontSize);
                }
                
                if(drops[i] * fontSize > height && Math.random() > 0.975) {
                    drops[i] = 0;
                }
                
                drops[i]++;
            }
        }

        setInterval(draw, 50);
        
        window.addEventListener('resize', () => {
            width = window.innerWidth;
            height = window.innerHeight;
            canvas.width = width;
            canvas.height = height;
            
            columns = Math.floor(width / fontSize) + 1;
            const newDrops = [];
            for(let x = 0; x < columns; x++) {
                newDrops[x] = drops[x] !== undefined ? drops[x] : Math.random() * -100;
            }
            drops = newDrops;
        });
    </script>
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
            <h2 style="color: #ff0000; text-align: center; margin-top: 50px;">CONNECTION REFUSED</h2>
            <div style="border: 1px solid #ff0000; padding: 20px; background-color: rgba(255, 0, 0, 0.1);">
                <p>>_ FATAL ERROR: CONNECTION TERMINATED BY NETWORK SECURITY OPERATION CENTER.</p>
                <p>>_ REASON: YOUR IP ADDRESS HAS BEEN BLACKLISTED FOR MALICIOUS ACTIVITY.</p>
                <p>>_ ALL FURTHER CONNECTION ATTEMPTS WILL BE BLOCKED AND LOGGED ALONG WITH YOUR SYSTEM FINGERPRINT.</p>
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
    content = """
    <p>>_ WELCOME TO THE INTERNAL EMPLOYEE PORTAL.</p>
    <p>>_ ESTABLISHING SECURE CONNECTION... <span style="color:#0f0">[OK]</span></p>
    <p>>_ ACCESSING DIRECTORIES...</p>
    <ul>
        <li><a href="/login">/auth/login</a></li>
        <li><a href="/search">/bin/search</a></li>
        <li><a href="/upload">/sys/upload</a></li>
        <li><a href="/logout">/auth/logout</a></li>
    </ul>
    """
    return render_template_string(HACKER_TEMPLATE, title="EMPLOYEE PORTAL", content=content)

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
        elif user == 'user' and pwd == 'user':
            session['authenticated'] = True
            session['role'] = 'user'
            return redirect('/upload')
        else:
            logger.info(f"{request.remote_addr} - - [{time.strftime('%d/%b/%Y:%H:%M:%S +0000')}] \"POST /login HTTP/1.1\" 401 512 (FAILED LOGIN)")
            error = "ACCESS DENIED. INVALID CREDENTIALS."
    
    content = '''
        <p>>_ PLEASE AUTHENTICATE TO CONTINUE.</p>
        <form method="POST">
            <div class="form-group">
                <label for="user">>_ USERNAME:</label>
                <input type="text" id="user" name="user" autocomplete="off" required>
            </div>
            <div class="form-group">
                <label for="pass">>_ PASSWORD:</label>
                <input type="password" id="pass" name="pass" required>
            </div>
            <input type="submit" value="Authenticate">
        </form>
    '''
    return render_template_string(HACKER_TEMPLATE, title="RESTRICTED AREA", content=content, error=error)

@app.route('/admin')
def admin_dashboard():
    if not session.get('authenticated') or session.get('role') != 'admin':
        return redirect('/login')
        
    logger.info(f"{request.remote_addr} - - [{time.strftime('%d/%b/%Y:%H:%M:%S +0000')}] \"GET /admin HTTP/1.1\" 200 512 (HONEYPOT ACCESSED)")
    content = """
    <p style="color: #0f0; font-weight: bold; font-size: 1.2em;">>_ AUTHENTICATION SUCCESSFUL.</p>
    <p>>_ DOWNLOADING CONFIDENTIAL FILES... <span style="color:#0f0">100%</span></p>
    <div style="border: 1px dashed #00ff00; padding: 15px; margin-top: 20px; background-color: rgba(0,255,0,0.05);">
        <h3 style="margin-top: 0; color: #fff;">TOP SECRET CORPORATE DATA</h3>
        <p>Project: OMEGA-PROTOCOL</p>
        <p>Status: <span style="color: #ff0000;">CLASSIFIED</span></p>
        <p>Note: Warning, you have breached the honeypot! Your IP has been logged and reported.</p>
    </div>
    <a href="/" class="btn" style="margin-top: 20px;">Return to Main System</a>
    """
    return render_template_string(HACKER_TEMPLATE, title="ADMINISTRATOR ACCESS", content=content)

@app.route('/search')
def search():
    query = request.args.get('q', '')
    content = f'''
        <p>>_ SYSTEM QUERY INTERFACE</p>
        <form method="GET" action="/search">
            <div class="form-group">
                <label for="q">>_ ENTER SEARCH TERM:</label>
                <input type="text" id="q" name="q" value="{query}" autocomplete="off">
            </div>
            <input type="submit" value="Execute Query">
        </form>
    '''
    # Log the raw query 
    if query:
        timestamp = time.strftime('%d/%b/%Y:%H:%M:%S +0000')
        logger.info(f"{request.remote_addr} - - [{timestamp}] \"GET /search?q={query} HTTP/1.1\" 200 512 SEARCH_QUERY=[{query}]")
        content += f'''
        <div style="margin-top: 30px; border-top: 1px dashed #0f0; padding-top: 20px;">
            <p>>_ SEARCH RESULTS FOR: <span style="color: #fff;">{query}</span></p>
            <p>>_ 0 RECORDS FOUND MATCHING CRITERIA.</p>
        </div>
        '''
        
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

    content = f'''
        <p>>_ SYSTEM PORTRAIT UPLOAD PORTAL</p>
        <p>>_ ACCEPTED FORMATS: JPG, JPEG, PNG</p>
        {f'<p style="color: #0f0;">>_ {msg}</p>' if msg else ''}
        <form method="POST" enctype="multipart/form-data">
            <div class="form-group">
                <label for="file">>_ SELECT FILE:</label>
                <input type="file" id="file" name="file" style="border: none; padding: 0;">
            </div>
            <input type="submit" value="Upload File">
        </form>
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
    
    app.run(host='0.0.0.0', port=8888, debug=False)
