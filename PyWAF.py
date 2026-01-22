from flask import Flask, request, abort
import re
import logging
from datetime import datetime, timedelta

# Initialize the Flask application
app = Flask(__name__)

# Configure logging to save attack details
logging.basicConfig(filename='waf_logs.txt', level=logging.INFO, format='%(asctime)s - %(message)s')

# --- GLOBAL STATE (IN-MEMORY) ---
# Dictionary to track banned IPs: { '192.168.1.5': ban_expiry_time }
ip_ban_list = {}
# Dictionary to track offense count: { '192.168.1.5': count }
request_count = {}

# --- SECURITY SIGNATURES (RULES) ---
# Common SQL Injection patterns
SQLI_PATTERNS = [
    r"union\s+select",
    r"waitfor\s+delay",
    r"drop\s+table",
    r"or\s+1=1",
    r"--",
    r"insert\s+into",
    r"update\s+set",
    r"select\s+\*\s+from"
]

# Common Cross-Site Scripting (XSS) patterns
XSS_PATTERNS = [
    r"<script>",
    r"javascript:",
    r"onerror=",
    r"onload=",
    r"alert\(",
    r"document\.cookie",
    r"\"><img"
]

def is_banned(ip):
    if ip in ip_ban_list:
        if datetime.now() < ip_ban_list[ip]:
            return True
        else:
            del ip_ban_list[ip]
            if ip in request_count:
                del request_count[ip]
    return False

def record_offense(ip):
    if ip not in request_count:
        request_count[ip] = 0
    
    request_count[ip] += 1
    print(f"⚠️  WARNING: Suspicious activity from {ip}. Strike {request_count[ip]}/3")

    if request_count[ip] >= 3:
        print(f"🚫 BANNING IP: {ip} for 60 seconds!")
        ip_ban_list[ip] = datetime.now() + timedelta(seconds=60)

def check_payload(data):
    if not data:
        return None
        
    data = str(data).lower() 
    
    for pattern in SQLI_PATTERNS:
        if re.search(pattern, data):
            logging.warning(f"🚨 SQL INJECTION DETECTED: Pattern '{pattern}' found in payload: {data}")
            return "SQL Injection"

    for pattern in XSS_PATTERNS:
        if re.search(pattern, data):
            logging.warning(f"🚨 XSS ATTACK DETECTED: Pattern '{pattern}' found in payload: {data}")
            return "XSS Attack"
            
    return None

@app.before_request
def waf_protection():
    """
    Middleware that runs before every request.
    Checks for bans first, then inspects the request content.
    """
    client_ip = request.remote_addr
    
    # 1. CHECK BAN STATUS FIRST
    if is_banned(client_ip):
        print(f"🔒 BLOCKED CONNECTION: {client_ip} is strictly banned.")
        abort(403, description="You are temporarily banned due to suspicious activity.")

    # print(f"[*] Inspecting request from: {client_ip}") # Uncomment for verbose output

    # 2. INSPECT URL PARAMETERS (GET)
    for key, value in request.args.items():
        threat = check_payload(value)
        if threat:
            record_offense(client_ip)
            print(f"⛔ BLOCKED: {threat} attack attempt from {client_ip} in Query Params.")
            abort(403, description=f"Malicious Activity Detected: {threat}")

    # 3. INSPECT FORM DATA (POST)
    for key, value in request.form.items():
        threat = check_payload(value)
        if threat:
            record_offense(client_ip)
            print(f"⛔ BLOCKED: {threat} attack attempt from {client_ip} in Form Data.")
            abort(403, description=f"Malicious Activity Detected: {threat}")

    # 4. INSPECT USER-AGENT (Scanner Detection)
    user_agent = request.headers.get("User-Agent", "").lower()
    if "sqlmap" in user_agent or "nikto" in user_agent or "nessus" in user_agent:
        record_offense(client_ip)
        print(f"⛔ BLOCKED: Automated Scanner detected ({user_agent}) from {client_ip}.")
        abort(403, description="Automated Scanners are not allowed.")

# --- DUMMY ROUTES FOR TESTING ---

@app.route('/')
def home():
    return """
    <div style="text-align:center; margin-top:50px; font-family:Arial;">
        <h1>🛡️ PyWAF Secure Server</h1>
        <p>This web application is protected by a custom Python WAF.</p>
        <p><i>Stateful Protection Active: 3 Strikes = 60 Second Ban</i></p>
        <hr>
        <h3>Test the Firewall:</h3>
        <form action="/search" method="GET">
            <input type="text" name="q" placeholder="Try SQLi or XSS here..." style="width:300px; padding:10px;">
            <input type="submit" value="Search" style="padding:10px;">
        </form>
    </div>
    """

@app.route('/search')
def search():
    query = request.args.get('q', '')
    return f"<h2 style='text-align:center;'>Search Results for: {query}</h2><p style='text-align:center;'>No results found (Safe query).</p>"

@app.route('/login', methods=['POST'])
def login():
    username = request.form.get('username')
    return f"<h2>Welcome {username}</h2>"

if __name__ == '__main__':
    print("\n" + "="*50)
    print("🔥 PyWAF (Web Application Firewall) Started")
    print("🛡️  Protection Active against SQLi, XSS, and Scanners")
    print("🚫 Stateful Banning System: ENABLED (3 Strikes Rule)")
    print(f"📝 Logs are being saved to 'waf_logs.txt'")
    print("="*50 + "\n")
    app.run(host='0.0.0.0', port=5000, debug=False)