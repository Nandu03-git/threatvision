#!/usr/bin/env bash
set -euo pipefail

# ============================================================
# ThreatVision AI
# Automated VAPT Dashboard
# Single Bash File
# ============================================================

APP_DIR="${HOME}/threatvision-vapt"
SERVER="${APP_DIR}/server.py"

mkdir -p "$APP_DIR"

PORT="${PORT:-8080}"

# ============================================================
# Python server
# ============================================================

cat > "$SERVER" <<'PY'
#!/usr/bin/env python3

import os
import re
import html
import json
import shutil
import subprocess
import threading
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

HOST = "127.0.0.1"
PORT = int(os.environ.get("TV_PORT", "8080"))

BASE = os.path.expanduser("~/threatvision-vapt")
REPORTS = os.path.join(BASE, "reports")
RESULTS = os.path.join(BASE, "results")

os.makedirs(REPORTS, exist_ok=True)
os.makedirs(RESULTS, exist_ok=True)

RESULT_FILE = os.path.join(RESULTS, "latest.txt")
HTML_REPORT = os.path.join(REPORTS, "ThreatVision-VAPT-Report.html")
PDF_REPORT = os.path.join(REPORTS, "ThreatVision-VAPT-Report.pdf")

state = {
    "status": "Pending Assessment",
    "target": "",
    "target_type": "",
    "profile": "Standard",
    "tools": [],
    "current_tool": "",
    "progress": 0,
    "started": "",
    "completed": "",
    "message": "Ready for assessment",
    "error": ""
}

lock = threading.Lock()


# ============================================================
# Helpers
# ============================================================

def timestamp():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def available(tool):
    return shutil.which(tool) is not None


def write_result(text):
    with open(
        RESULT_FILE,
        "a",
        encoding="utf-8",
        errors="ignore"
    ) as f:
        f.write(text)


def execute(command, timeout=900):

    try:

        result = subprocess.run(
            command,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=timeout
        )

        return result.stdout

    except subprocess.TimeoutExpired:
        return "\n[SCAN TIMEOUT]\n"

    except Exception as e:
        return "\n[ERROR] " + str(e) + "\n"


# ============================================================
# Target validation
# ============================================================

def validate_target(target):

    target = target.strip()

    if not target:
        return False, "Target cannot be empty."

    if len(target) > 255:
        return False, "Target is too long."

    # Block shell/control characters.
    if any(c in target for c in [";", "|", "&", "`", "$", "\n", "\r"]):
        return False, "Invalid characters in target."

    # URL
    if re.match(
        r"^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/.*)?$",
        target
    ):
        return True, "URL"

    # IPv4 / hostname
    if re.match(
        r"^[A-Za-z0-9.-]+(?::[0-9]{1,5})?$",
        target
    ):
        return True, "HOST"

    return False, "Enter a valid URL, hostname, or IP address."


def host_from_target(target):

    value = target

    value = re.sub(
        r"^https?://",
        "",
        value,
        flags=re.I
    )

    value = value.split("/")[0]

    return value


def url_from_target(target):

    if target.startswith("http://") or target.startswith("https://"):
        return target

    return "http://" + target


# ============================================================
# Individual VAPT modules
# ============================================================

def scan_nmap(target):

    write_result("\n\n")
    write_result("=" * 75 + "\n")
    write_result("NMAP - NETWORK / SERVICE ASSESSMENT\n")
    write_result("=" * 75 + "\n\n")

    if not available("nmap"):
        write_result("[SKIPPED] Nmap is not installed.\n")
        return

    host = host_from_target(target)

    output = execute([
        "nmap",
        "-sV",
        "--script", "vuln",
        host
    ])

    write_result(output)


def scan_nikto(target):

    write_result("\n\n")
    write_result("=" * 75 + "\n")
    write_result("NIKTO - WEB SERVER ASSESSMENT\n")
    write_result("=" * 75 + "\n\n")

    if not available("nikto"):
        write_result("[SKIPPED] Nikto is not installed.\n")
        return

    url = url_from_target(target)

    output = execute([
        "nikto",
        "-h",
        url
    ])

    write_result(output)


def scan_whatweb(target):

    write_result("\n\n")
    write_result("=" * 75 + "\n")
    write_result("WHATWEB - TECHNOLOGY IDENTIFICATION\n")
    write_result("=" * 75 + "\n\n")

    if not available("whatweb"):
        write_result("[SKIPPED] WhatWeb is not installed.\n")
        return

    url = url_from_target(target)

    output = execute([
        "whatweb",
        url
    ])

    write_result(output)


def scan_nuclei(target):

    write_result("\n\n")
    write_result("=" * 75 + "\n")
    write_result("NUCLEI - VULNERABILITY ASSESSMENT\n")
    write_result("=" * 75 + "\n\n")

    if not available("nuclei"):
        write_result("[SKIPPED] Nuclei is not installed.\n")
        return

    url = url_from_target(target)

    output = execute([
        "nuclei",
        "-u",
        url,
        "-severity",
        "info,low,medium,high,critical",
        "-no-color"
    ])

    write_result(output)


def scan_sslscan(target):

    write_result("\n\n")
    write_result("=" * 75 + "\n")
    write_result("SSLSCAN - TLS / SSL ASSESSMENT\n")
    write_result("=" * 75 + "\n\n")

    if not available("sslscan"):
        write_result("[SKIPPED] SSLScan is not installed.\n")
        return

    host = host_from_target(target)

    output = execute([
        "sslscan",
        host
    ])

    write_result(output)


SCANNERS = {
    "nmap": scan_nmap,
    "nikto": scan_nikto,
    "whatweb": scan_whatweb,
    "nuclei": scan_nuclei,
    "sslscan": scan_sslscan
}


# ============================================================
# Report
# ============================================================

def create_html_report():

    if not os.path.exists(RESULT_FILE):
        results = "No scan results."
    else:
        with open(
            RESULT_FILE,
            "r",
            encoding="utf-8",
            errors="ignore"
        ) as f:
            results = f.read()

    safe_results = html.escape(results)

    tools_html = ""

    for tool in state["tools"]:
        tools_html += "<li>" + html.escape(tool.upper()) + "</li>"

    document = f"""<!DOCTYPE html>

<html>

<head>

<meta charset="UTF-8">

<title>ThreatVision AI VAPT Report</title>

<style>

body {{
    margin:0;
    padding:40px;
    background:#050812;
    color:#e8f1ff;
    font-family:Arial,Helvetica,sans-serif;
}}

.container {{
    max-width:1100px;
    margin:auto;
}}

.header {{
    background:#0c1629;
    border:1px solid #24415f;
    border-radius:15px;
    padding:30px;
}}

h1 {{
    color:#22d3ee;
}}

h2 {{
    color:#38bdf8;
    border-bottom:1px solid #243b59;
    padding-bottom:10px;
}}

.meta {{
    color:#8293ad;
}}

.complete {{
    color:#22c55e;
    font-weight:bold;
}}

.card {{
    display:inline-block;
    vertical-align:top;
    width:220px;
    margin:10px 10px 10px 0;
    padding:20px;
    background:#0c1629;
    border:1px solid #24415f;
    border-radius:12px;
}}

pre {{
    background:#02050c;
    color:#cbd7ea;
    padding:20px;
    border-radius:10px;
    white-space:pre-wrap;
    overflow-wrap:anywhere;
}}

.footer {{
    text-align:center;
    color:#566983;
    margin-top:40px;
}}

</style>

</head>

<body>

<div class="container">

<div class="header">

<h1>ThreatVision AI</h1>

<h2>Vulnerability Assessment & Penetration Testing Report</h2>

<p class="meta">
<strong>Target:</strong>
{html.escape(state["target"])}
</p>

<p class="meta">
<strong>Target Type:</strong>
{html.escape(state["target_type"])}
</p>

<p class="meta">
<strong>Scan Profile:</strong>
{html.escape(state["profile"])}
</p>

<p class="meta">
<strong>Started:</strong>
{html.escape(state["started"])}
</p>

<p class="meta">
<strong>Completed:</strong>
{html.escape(state["completed"])}
</p>

<p class="complete">
ASSESSMENT COMPLETED
</p>

</div>

<br>

<div class="card">
<strong>Target</strong>
<br><br>
{html.escape(state["target"])}
</div>

<div class="card">
<strong>Tools</strong>
<br><br>
{len(state["tools"])}
</div>

<div class="card">
<strong>Status</strong>
<br><br>
Completed
</div>

<h2>Selected VAPT Tools</h2>

<ul>
{tools_html}
</ul>

<h2>Assessment Results</h2>

<pre>{safe_results}</pre>

<h2>Disclaimer</h2>

<p>
This report was generated by automated security assessment tools.
Findings should be manually validated before remediation or risk
decisions are made.
</p>

<div class="footer">
ThreatVision AI • Security Operations Center
</div>

</div>

</body>

</html>
"""

    with open(
        HTML_REPORT,
        "w",
        encoding="utf-8"
    ) as f:
        f.write(document)


def create_pdf():

    if os.path.exists(PDF_REPORT):
        os.remove(PDF_REPORT)

    if available("wkhtmltopdf"):

        subprocess.run(
            [
                "wkhtmltopdf",
                "--quiet",
                HTML_REPORT,
                PDF_REPORT
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL
        )

        return os.path.exists(PDF_REPORT)

    for browser in [
        "chromium",
        "chromium-browser",
        "google-chrome"
    ]:

        if available(browser):

            subprocess.run(
                [
                    browser,
                    "--headless",
                    "--no-sandbox",
                    "--disable-gpu",
                    "--print-to-pdf=" + PDF_REPORT,
                    "file://" + HTML_REPORT
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )

            if os.path.exists(PDF_REPORT):
                return True

    return False


# ============================================================
# Scan worker
# ============================================================

def perform_scan(target, target_type, profile, tools):

    global state

    with lock:

        state["status"] = "Scanning"
        state["target"] = target
        state["target_type"] = target_type
        state["profile"] = profile
        state["tools"] = tools
        state["current_tool"] = ""
        state["progress"] = 0
        state["started"] = timestamp()
        state["completed"] = ""
        state["error"] = ""

        with open(
            RESULT_FILE,
            "w",
            encoding="utf-8"
        ) as f:

            f.write("ThreatVision AI\n")
            f.write("Automated VAPT Assessment\n")
            f.write("=" * 75 + "\n")
            f.write("Target: " + target + "\n")
            f.write("Target Type: " + target_type + "\n")
            f.write("Profile: " + profile + "\n")
            f.write("Started: " + state["started"] + "\n")
            f.write("Tools: " + ", ".join(tools) + "\n")

        total = len(tools)

        for index, tool in enumerate(tools):

            state["current_tool"] = tool.upper()
            state["message"] = "Running " + tool.upper()

            function = SCANNERS.get(tool)

            if function:
                function(target)

            state["progress"] = int(
                ((index + 1) / total) * 100
            )

        write_result("\n\n")
        write_result("=" * 75 + "\n")
        write_result("ASSESSMENT COMPLETED\n")
        write_result("=" * 75 + "\n")
        write_result("Completed: " + timestamp() + "\n")

        state["status"] = "Completed"
        state["current_tool"] = ""
        state["message"] = "Assessment completed"
        state["completed"] = timestamp()
        state["progress"] = 100

        create_html_report()
        create_pdf()


# ============================================================
# Dashboard
# ============================================================

def dashboard():

    status = html.escape(state["status"])

    if state["status"] == "Scanning":
        status_class = "running"
    elif state["status"] == "Completed":
        status_class = "complete"
    else:
        status_class = "pending"

    def checked(tool):

        if tool in state["tools"]:
            return "checked"

        return ""

    return f"""
<!DOCTYPE html>

<html>

<head>

<meta charset="UTF-8">

<meta name="viewport"
content="width=device-width,initial-scale=1">

<title>ThreatVision AI | VAPT</title>

<style>

* {{
    box-sizing:border-box;
}}

body {{
    margin:0;
    background:
        radial-gradient(
            circle at 15% 10%,
            rgba(56,189,248,.08),
            transparent 30%
        ),
        radial-gradient(
            circle at 85% 80%,
            rgba(139,92,246,.08),
            transparent 30%
        ),
        linear-gradient(
            135deg,
            #050812,
            #080e1c
        );

    color:#e8f1ff;
    font-family:Arial,Helvetica,sans-serif;
}}

.sidebar {{
    position:fixed;
    left:0;
    top:0;
    width:250px;
    height:100vh;
    padding:25px 15px;
    background:#060b17;
    border-right:1px solid #19304e;
}}

.logo {{
    padding:15px;
    margin-bottom:25px;
    color:#22d3ee;
    font-size:18px;
    font-weight:bold;
}}

.nav {{
    padding:13px 15px;
    margin:5px 0;
    border-radius:8px;
    color:#7d8ca5;
}}

.nav.active {{
    color:white;
    background:rgba(34,211,238,.09);
    border-left:2px solid #22d3ee;
}}

.main {{
    margin-left:250px;
}}

.topbar {{
    height:72px;
    padding:0 30px;
    display:flex;
    align-items:center;
    justify-content:space-between;
    background:rgba(5,10,22,.85);
    border-bottom:1px solid #19304e;
}}

.content {{
    padding:30px;
}}

.grid {{
    display:grid;
    grid-template-columns:repeat(4,1fr);
    gap:18px;
}}

.card {{
    padding:20px;
    background:rgba(12,22,40,.86);
    border:1px solid #1b3554;
    border-radius:14px;
}}

.card-title {{
    color:#71809d;
    font-size:10px;
    text-transform:uppercase;
    letter-spacing:1px;
}}

.number {{
    margin-top:12px;
    font-size:24px;
    font-weight:bold;
}}

.panel {{
    margin-top:20px;
    overflow:hidden;
    background:rgba(12,22,40,.86);
    border:1px solid #1b3554;
    border-radius:14px;
}}

.panel-head {{
    padding:18px 20px;
    border-bottom:1px solid #19304e;
    font-weight:bold;
}}

.panel-body {{
    padding:22px;
}}

.status {{
    display:inline-block;
    padding:8px 14px;
    border-radius:7px;
    font-size:13px;
}}

.pending {{
    color:#fbbf24;
    background:rgba(251,191,36,.1);
}}

.running {{
    color:#38bdf8;
    background:rgba(56,189,248,.1);
}}

.complete {{
    color:#22c55e;
    background:rgba(34,197,94,.1);
}}

input[type=text],
select {{
    width:100%;
    padding:13px;
    color:#e8f1ff;
    background:#060d1c;
    border:1px solid #274465;
    border-radius:8px;
    outline:none;
}}

input[type=text]:focus,
select:focus {{
    border-color:#22d3ee;
}}

label.field {{
    display:block;
    margin-bottom:8px;
    color:#8fa1bb;
    font-size:11px;
    text-transform:uppercase;
}}

.tools {{
    display:grid;
    grid-template-columns:repeat(5,1fr);
    gap:12px;
}}

.tool {{
    padding:18px;
    background:#091326;
    border:1px solid #203a5d;
    border-radius:10px;
}}

.tool:hover {{
    border-color:#22d3ee;
}}

.tool small {{
    display:block;
    margin-top:7px;
    color:#71809d;
}}

button {{
    border:0;
    padding:13px 20px;
    border-radius:8px;
    color:white;
    background:linear-gradient(135deg,#0891b2,#2563eb);
    cursor:pointer;
    font-weight:bold;
}}

button:hover {{
    opacity:.85;
}}

.download {{
    background:linear-gradient(135deg,#16a34a,#059669);
}}

.progress {{
    width:100%;
    height:10px;
    margin-top:15px;
    overflow:hidden;
    background:#172036;
    border-radius:20px;
}}

.progress-bar {{
    height:100%;
    background:linear-gradient(90deg,#22d3ee,#2563eb);
    transition:.4s;
}}

pre {{
    max-height:500px;
    overflow:auto;
    padding:20px;
    background:#02050c;
    color:#c4d4e8;
    border-radius:9px;
    white-space:pre-wrap;
}}

.muted {{
    color:#71809d;
}}

@media(max-width:1100px) {{

    .grid {{
        grid-template-columns:repeat(2,1fr);
    }}

    .tools {{
        grid-template-columns:repeat(2,1fr);
    }}

}}

@media(max-width:700px) {{

    .sidebar {{
        width:70px;
    }}

    .main {{
        margin-left:70px;
    }}

    .grid {{
        grid-template-columns:1fr;
    }}

    .tools {{
        grid-template-columns:1fr;
    }}

}}

</style>

</head>

<body>

<aside class="sidebar">

<div class="logo">
🛡 ThreatVision
</div>

<div class="nav active">
◈ Dashboard
</div>

<div class="nav">
🚨 Alerts
</div>

<div class="nav">
⚠ Incidents
</div>

<div class="nav active">
◉ VAPT Assessment
</div>

<div class="nav">
⌕ Threat Hunting
</div>

<div class="nav">
▤ Reports
</div>

<div class="nav">
⚙ Settings
</div>

</aside>


<main class="main">

<header class="topbar">

<div>
<strong>
SECURITY OPERATIONS CENTER
</strong>
</div>

<div>
🟢 VAPT ENGINE READY
</div>

</header>


<section class="content">

<h1>
Vulnerability Assessment & Penetration Testing
</h1>

<p class="muted">
Select an authorized target and configure the automated assessment.
</p>


<div class="grid">

<div class="card">

<div class="card-title">
Target
</div>

<div class="number">
{html.escape(state["target"] or "Not selected")}
</div>

</div>


<div class="card">

<div class="card-title">
Status
</div>

<div class="number">

<span class="status {status_class}">
{status}
</span>

</div>

</div>


<div class="card">

<div class="card-title">
Progress
</div>

<div class="number">
{state["progress"]}%
</div>

<div class="muted">
{html.escape(state["current_tool"] or "Ready")}
</div>

</div>


<div class="card">

<div class="card-title">
Profile
</div>

<div class="number">
{html.escape(state["profile"])}
</div>

</div>

</div>


<div class="panel">

<div class="panel-head">
VAPT Target Configuration
</div>

<div class="panel-body">

<form method="POST" action="/scan">

<label class="field">
Target
</label>

<input
type="text"
name="target"
placeholder="https://example.com or 192.168.1.100"
value="{html.escape(state["target"])}"
required
>

<br><br>

<label class="field">
Target Type
</label>

<select name="target_type">

<option value="Auto">
Auto Detect
</option>

<option value="URL">
URL / Web Application
</option>

<option value="IP">
IP Address
</option>

<option value="Hostname">
Hostname
</option>

</select>

<br><br>

<label class="field">
Scan Profile
</label>

<select name="profile">

<option value="Quick">
Quick Assessment
</option>

<option value="Standard" selected>
Standard Assessment
</option>

<option value="Full">
Full Assessment
</option>

</select>

<br><br>

<label class="field">
VAPT Tools
</label>

<div class="tools">

<label class="tool">

<input
type="checkbox"
name="tool"
value="nmap"
{checked("nmap")}
>

<strong>Nmap</strong>

<small>
Ports & services
</small>

</label>


<label class="tool">

<input
type="checkbox"
name="tool"
value="nikto"
{checked("nikto")}
>

<strong>Nikto</strong>

<small>
Web server checks
</small>

</label>


<label class="tool">

<input
type="checkbox"
name="tool"
value="whatweb"
{checked("whatweb")}
>

<strong>WhatWeb</strong>

<small>
Technology detection
</small>

</label>


<label class="tool">

<input
type="checkbox"
name="tool"
value="nuclei"
{checked("nuclei")}
>

<strong>Nuclei</strong>

<small>
Vulnerability templates
</small>

</label>


<label class="tool">

<input
type="checkbox"
name="tool"
value="sslscan"
{checked("sslscan")}
>

<strong>SSLScan</strong>

<small>
TLS assessment
</small>

</label>

</div>

<br>

<label>

<input
type="checkbox"
name="authorization"
value="yes"
required
>

I confirm that I am authorized to assess this target.

</label>

<br><br>

<button type="submit">
▶ START VAPT SCAN
</button>

</form>

</div>

</div>


<div class="panel">

<div class="panel-head">
Assessment Progress
</div>

<div class="panel-body">

<strong>
{html.escape(state["message"])}
</strong>

<div class="progress">

<div
class="progress-bar"
style="width:{state["progress"]}%">
</div>

</div>

<p class="muted">

Current Tool:
{html.escape(state["current_tool"] or "None")}

</p>

</div>

</div>


<div class="panel">

<div class="panel-head">
Live Assessment Results
</div>

<div class="panel-body">

<pre id="results">Loading...</pre>

</div>

</div>


<div class="panel">

<div class="panel-head">
VAPT Report
</div>

<div class="panel-body">

<a href="/report">

<button class="download">
⬇ DOWNLOAD PDF REPORT
</button>

</a>

&nbsp;

<a href="/html-report">

<button>
VIEW HTML REPORT
</button>

</a>

</div>

</div>

</section>

</main>


<script>

async function refreshResults() {{

    try {{

        const response =
            await fetch("/results");

        const text =
            await response.text();

        document.getElementById("results")
            .textContent = text;

    }} catch(e) {{

        console.log(e);

    }}

}}

async function refreshStatus() {{

    try {{

        const response =
            await fetch("/status");

        const data =
            await response.json();

        if(data.status === "Scanning") {{
            location.reload();
        }}

    }} catch(e) {{

        console.log(e);

    }}

}}

refreshResults();

setInterval(refreshResults, 2000);

setInterval(refreshStatus, 4000);

</script>

</body>

</html>
"""


# ============================================================
# HTTP server
# ============================================================

class Handler(BaseHTTPRequestHandler):

    def log_message(self, format, *args):
        pass


    def send_html(self, content, code=200):

        data = content.encode("utf-8")

        self.send_response(code)

        self.send_header(
            "Content-Type",
            "text/html; charset=utf-8"
        )

        self.send_header(
            "Content-Length",
            str(len(data))
        )

        self.end_headers()

        self.wfile.write(data)


    def do_GET(self):

        path = self.path.split("?")[0]


        if path == "/":

            self.send_html(dashboard())
            return


        if path == "/status":

            data = json.dumps(state).encode()

            self.send_response(200)

            self.send_header(
                "Content-Type",
                "application/json"
            )

            self.send_header(
                "Content-Length",
                str(len(data))
            )

            self.end_headers()

            self.wfile.write(data)

            return


        if path == "/results":

            if os.path.exists(RESULT_FILE):

                with open(
                    RESULT_FILE,
                    "r",
                    encoding="utf-8",
                    errors="ignore"
                ) as f:

                    data = f.read()

            else:

                data = "No VAPT assessment started."


            encoded = data.encode("utf-8")

            self.send_response(200)

            self.send_header(
                "Content-Type",
                "text/plain; charset=utf-8"
            )

            self.send_header(
                "Content-Length",
                str(len(encoded))
            )

            self.end_headers()

            self.wfile.write(encoded)

            return


        if path == "/report":

            if not os.path.exists(PDF_REPORT):

                self.send_html(
                    """
                    <h2>PDF report is not available yet.</h2>
                    <a href="/">Return to dashboard</a>
                    """,
                    404
                )

                return


            with open(PDF_REPORT, "rb") as f:
                data = f.read()


            self.send_response(200)

            self.send_header(
                "Content-Type",
                "application/pdf"
            )

            self.send_header(
                "Content-Disposition",
                'attachment; filename="ThreatVision-VAPT-Report.pdf"'
            )

            self.send_header(
                "Content-Length",
                str(len(data))
            )

            self.end_headers()

            self.wfile.write(data)

            return


        if path == "/html-report":

            if not os.path.exists(HTML_REPORT):

                self.send_html(
                    """
                    <h2>HTML report is not available yet.</h2>
                    <a href="/">Return to dashboard</a>
                    """,
                    404
                )

                return


            with open(
                HTML_REPORT,
                "rb"
            ) as f:

                data = f.read()


            self.send_response(200)

            self.send_header(
                "Content-Type",
                "text/html; charset=utf-8"
            )

            self.send_header(
                "Content-Length",
                str(len(data))
            )

            self.end_headers()

            self.wfile.write(data)

            return


        self.send_html(
            """
            <h1>404</h1>
            <p>Page not found.</p>
            <a href="/">Return to dashboard</a>
            """,
            404
        )


    def do_POST(self):

        if self.path != "/scan":

            self.send_html(
                "<h1>404</h1>",
                404
            )

            return


        if state["status"] == "Scanning":

            self.send_html(
                """
                <h2>A VAPT scan is already running.</h2>
                <a href="/">Return to dashboard</a>
                """
            )

            return


        length = int(
            self.headers.get(
                "Content-Length",
                "0"
            )
        )

        body = self.rfile.read(length).decode()

        params = parse_qs(body)

        target = params.get(
            "target",
            [""]
        )[0].strip()

        target_type = params.get(
            "target_type",
            ["Auto"]
        )[0]

        profile = params.get(
            "profile",
            ["Standard"]
        )[0]

        authorization = params.get(
            "authorization",
            [""]
        )[0]

        tools = params.get(
            "tool",
            []
        )


        if authorization != "yes":

            self.send_html(
                """
                <h2>Authorization confirmation required.</h2>
                <a href="/">Return to dashboard</a>
                """,
                400
            )

            return


        valid, detected = validate_target(target)

        if not valid:

            self.send_html(
                "<h2>Invalid target</h2>"
                "<p>" + html.escape(detected) + "</p>"
                "<a href='/'>Return to dashboard</a>",
                400
            )

            return


        if target_type == "Auto":

            target_type = detected


        allowed = {
            "nmap",
            "nikto",
            "whatweb",
            "nuclei",
            "sslscan"
        }

        tools = [
            tool
            for tool in tools
            if tool in allowed
        ]


        if not tools:

            self.send_html(
                """
                <h2>Select at least one VAPT tool.</h2>
                <a href="/">Return to dashboard</a>
                """,
                400
            )

            return


        # Profile controls.
        if profile == "Quick":

            tools = [
                t for t in tools
                if t in ["nmap", "whatweb"]
            ]

        elif profile == "Full":

            # Full uses all selected tools.
            pass


        if not tools:

            self.send_html(
                """
                <h2>No tools are available for the selected profile.</h2>
                <a href="/">Return to dashboard</a>
                """,
                400
            )

            return


        thread = threading.Thread(
            target=perform_scan,
            args=(
                target,
                target_type,
                profile,
                tools
            ),
            daemon=True
        )

        thread.start()


        self.send_response(303)

        self.send_header(
            "Location",
            "/"
        )

        self.end_headers()


# ============================================================
# Server
# ============================================================

print()
print("=" * 60)
print("             THREATVISION AI")
print("              VAPT ENGINE")
print("=" * 60)
print()
print("Dashboard : http://127.0.0.1:" + str(PORT))
print("Reports   : " + REPORTS)
print()
print("Press Ctrl+C to stop.")
print()

server = ThreadingHTTPServer(
    (HOST, PORT),
    Handler
)

server.serve_forever()

PY

# ============================================================
# Start
# ============================================================

if ! command -v python3 >/dev/null 2>&1; then
    echo "Python 3 is required."
    exit 1
fi

# Automatically choose another port if 8080 is busy.
if command -v ss >/dev/null 2>&1 &&
   ss -ltn 2>/dev/null | grep -q ":${PORT} "; then

    echo "Port ${PORT} is already in use."

    for candidate in 8081 8082 8083 8084 8085 8090 8888; do

        if ! ss -ltn 2>/dev/null | grep -q ":${candidate} "; then
            PORT="$candidate"
            break
        fi

    done
fi

export TV_PORT="$PORT"

echo ""
echo "============================================================"
echo "                 THREATVISION AI"
echo "                 AUTOMATED VAPT"
echo "============================================================"
echo ""
echo "Dashboard:"
echo "http://127.0.0.1:${PORT}"
echo ""
echo "Target:"
echo "User selectable"
echo ""
echo "Reports:"
echo "${APP_DIR}/reports"
echo ""
echo "============================================================"
echo ""

python3 "$SERVER"
