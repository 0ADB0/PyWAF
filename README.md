# PyWAF (Python Web Application Firewall) 🛡️

**PyWAF** is a smart, rule-based Web Application Firewall designed to protect web applications from common cyber attacks. It acts as a middleware that intercepts incoming HTTP requests, filters them based on security signatures, and intelligently bans malicious IP addresses.

Unlike simple filters, PyWAF is **Stateful**; it remembers attackers and temporarily bans them after repeated offenses.

## 📌 Features

- **SQL Injection Protection:** Detects and blocks payloads containing SQL keywords (e.g., `UNION SELECT`, `OR 1=1`).
- **XSS (Cross-Site Scripting) Prevention:** Blocks malicious scripts and tags (e.g., `<script>`, `alert()`).
- **Stateful IP Banning:** - Tracks suspicious behavior per IP address.
  - **3 Strikes Rule:** If an IP attempts 3 attacks, it is automatically banned for 60 seconds.
- **Bot/Scanner Blocking:** Identifies and bans known automated vulnerability scanners like **SqlMap**, **Nikto**, and **Nessus**.
- **Logging:** Automatically logs all blocked attempts to `waf_logs.txt`.

## ⚙️ Installation

1. Clone the repository:
   ```bash
   git clone [https://github.com/0ADB0/PyWAF.git](https://github.com/0ADB0/PyWAF.git)
   cd PyWAF
Install the required dependencies:

Bash

pip install -r requirements.txt
🚀 Usage
Start the secure server (WAF):

Bash

python pywaf.py
The server will start running on http://127.0.0.1:5000.

🧪 How to Test (Attack Simulation)
1. Basic Attacks
Try to inject malicious code in the search bar:

SQLi: ' OR 1=1 --

XSS: <script>alert('Test')</script>

Result: You will receive a 403 Forbidden error.

2. Testing the Ban System (New!) 🚫
PyWAF now remembers you. Try to attack 3 times in a row.

Attack 1 -> Blocked (Strike 1)

Attack 2 -> Blocked (Strike 2)

Attack 3 -> Blocked (Strike 3 - BANNED)

Result: After the 3rd attempt, even innocent requests (like visiting the home page) will be blocked with the message: "You are temporarily banned".

📝 Logs
All blocked attacks are recorded in waf_logs.txt for forensic analysis:

Plaintext

2023-10-25 14:30:12,456 - 🚨 SQL INJECTION DETECTED: Pattern 'union select' found...
⚠️ Disclaimer
This tool is an educational prototype demonstrating "Stateful Firewall" logic using Python. It is not intended for high-traffic production environments.