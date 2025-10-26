import os
import csv
import io
import socket
import ssl
import datetime
from urllib.parse import urlparse
from flask import Blueprint, request, render_template_string, redirect, url_for

# Optional libs for live checks
try:
    import idna
except Exception:
    idna = None
try:
    import dns.message, dns.query, dns.exception
except Exception:
    dns = None

# Try to import your real scanner; fallback to dummy
try:
    from ids.suspicious_scanner import scan_target
except Exception:
    def scan_target(target):
        return {"target": target, "open_ports": {}, "reputation": {}}

vuln_bp = Blueprint('vuln_bp', __name__, template_folder='Templates')


# ------------------ Helper functions ------------------
def _get_open_ports_for_ip(results, ip):
    open_ports = results.get("open_ports", {})
    if not isinstance(open_ports, dict):
        return []
    if ip in open_ports:
        ports = open_ports[ip]
        return ports if isinstance(ports, (list, tuple)) else [ports]
    return []

def _get_reputation_for_ip(results, ip):
    rep = results.get("reputation", {})
    if not isinstance(rep, dict):
        return {}
    if ip in rep:
        return rep[ip]
    return {}

def fetch_tls_info(host, port=443, timeout=5):
    info = {}
    try:
        host_sni = host
        if idna:
            try:
                host_sni = idna.encode(host).decode('ascii')
            except Exception:
                host_sni = host

        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE

        with socket.create_connection((host_sni, port), timeout=timeout) as s:
            with ctx.wrap_socket(s, server_hostname=host_sni) as ssock:
                cert = ssock.getpeercert()

        cn = next((v for rdn in cert.get("subject", ()) for k,v in rdn if k=="commonName"), None)
        issuer = next((v for rdn in cert.get("issuer", ()) for k,v in rdn if k=="commonName"), None)
        notBefore = cert.get("notBefore")
        notAfter = cert.get("notAfter")
        now = datetime.datetime.utcnow()
        self_signed = bool(issuer and cn and issuer==cn)
        expired = False
        if notAfter:
            try:
                expired = now > datetime.datetime.strptime(notAfter, "%b %d %H:%M:%S %Y %Z")
            except:
                expired = False
        cn_mismatch = bool(cn and host.lower() not in cn.lower())

        info.update({
            "cert_cn": cn,
            "issuer": issuer,
            "notBefore": notBefore,
            "notAfter": notAfter,
            "self_signed": self_signed,
            "expired": expired,
            "cn_mismatch": cn_mismatch
        })
    except Exception as e:
        info["error"] = str(e)
    return info

def check_open_dns_resolver(ip, timeout=2):
    info = {"is_open_resolver": False}
    if dns is None:
        info["error"] = "dnspython not installed"
        return info
    try:
        q = dns.message.make_query("example.com", dns.rdatatype.A)
        resp = dns.query.udp(q, ip, timeout=timeout)
        if resp and resp.answer:
            info["is_open_resolver"] = True
            info["answer_count"] = len(resp.answer)
    except Exception as e:
        info["error"] = str(e)
    return info

def detect_vulnerabilities_for_ip(ip, result):
    vulns = []
    open_ports = _get_open_ports_for_ip(result, ip) or []
    rep = _get_reputation_for_ip(result, ip) or {}
    rep_score = rep.get("abuseConfidenceScore", 0)

    if rep_score >= 50:
        vulns.append("🚨 Suspicious IP (High Abuse Score)")
    if any(p in [21,23,25,445,3389] for p in open_ports):
        vulns.append("⚠️ Sensitive/Open Port(s) Found")
    if 80 in open_ports and 443 not in open_ports:
        vulns.append("🔓 Insecure HTTP Detected (No HTTPS)")

    if not vulns:
        vulns.append("✅ None Detected")
    return vulns

def format_reputation(results):
    formatted = {}
    rep = results.get("reputation", {})
    for ip, r in rep.items():
        if isinstance(r, dict):
            formatted[str(ip)] = (
                f"<b>Abuse Score:</b> {r.get('abuseConfidenceScore','N/A')}<br>"
                f"<b>Reports:</b> {r.get('totalReports','N/A')}<br>"
                f"<b>Country:</b> {r.get('countryCode','N/A')}<br>"
                f"<b>ISP:</b> {r.get('isp','N/A')}<br>"
                f"<b>Usage:</b> {r.get('usageType','N/A')}"
            )
        else:
            formatted[str(ip)] = str(r)
    results["formatted_reputation"] = formatted
    return results

# ------------------ Colorful HTML UI ------------------
INDEX_HTML = """
<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>AI-based IDS Dashboard</title>
<style>
  body {
    font-family: 'Segoe UI', sans-serif;
    background: linear-gradient(135deg, #0f172a, #1e3a8a);
    color: #e5e7eb;
    padding: 30px;
  }
  h1 {
    text-align: center;
    color: #93c5fd;
  }
  .card {
    background: rgba(255,255,255,0.1);
    padding: 20px;
    border-radius: 16px;
    box-shadow: 0 4px 20px rgba(0,0,0,0.3);
    margin-bottom: 20px;
  }
  input[type=text], input[type=file] {
    padding: 10px;
    border-radius: 8px;
    border: none;
    width: 240px;
  }
  input[type=submit] {
    padding: 10px 18px;
    border-radius: 8px;
    background: linear-gradient(90deg, #6366f1, #3b82f6);
    color: white;
    font-weight: bold;
    border: none;
    cursor: pointer;
  }
  table {
    border-collapse: collapse;
    width: 100%;
    margin-top: 15px;
  }
  th, td {
    padding: 10px;
    border: 1px solid #475569;
    text-align: left;
    vertical-align: top;
  }
  th {
    background: #1e293b;
  }
  tr:nth-child(even) {
    background: rgba(255,255,255,0.05);
  }
  pre {
    font-family: monospace;
    font-size: 13px;
    margin: 0;
  }
</style>
</head>
<body>
  <h1>AI-based Intrusion Detection Dashboard</h1>

  <div class="card">
    <form action="/ui_check_ip" method="post">
      <input type="text" name="ip" placeholder="IP(s), comma-separated">
      <input type="text" name="url" placeholder="URL(s), comma-separated">
      <input type="submit" value="Run Scan">
    </form>
    <br>
    <form action="/upload_csv" method="post" enctype="multipart/form-data">
      <input type="file" name="csvfile" accept=".csv">
      <input type="submit" value="Upload CSV">
    </form>
  </div>

  {% if result %}
  <div class="card">
    <h2>Scan Results</h2>
    <table>
      <thead>
        <tr>
          <th>IP / Host</th>
          <th>Open Ports</th>
          <th>Vulnerabilities</th>
          <th>Reputation</th>
        </tr>
      </thead>
      <tbody>
        {% for ip in result.resolved_ips %}
        <tr>
          <td>{{ ip }}</td>
          <td>{{ result.open_ports[ip]|join(', ') if result.open_ports[ip] else 'None' }}</td>
          <td>{% for v in result.vuln_summary[ip] %}• {{ v }}<br>{% endfor %}</td>
          <td>{{ result.formatted_reputation.get(ip)|safe if result.formatted_reputation.get(ip) else 'N/A' }}</td>
        </tr>
        {% endfor %}
      </tbody>
    </table>
  </div>
  {% endif %}
</body>
</html>
"""

# ------------------ Routes ------------------
@vuln_bp.route
def index():
    return render_template_string(INDEX_HTML)

@vuln_bp.route('/ui_check_ip', methods=['POST'])
def ui_check_ip():
    ips_raw = request.form.get('ip','').strip()
    urls_raw = request.form.get('url','').strip()
    if not ips_raw and not urls_raw:
        return redirect(url_for('index'))

    ips = [p.strip() for p in ips_raw.split(',') if p.strip()]
    for u in [x.strip() for x in urls_raw.split(',') if x.strip()]:
        host = urlparse(u).hostname or u
        ips.append(host)

    results = {"open_ports": {}, "reputation": {}}
    for ip in ips:
        scan = scan_target(ip) or {}
        results["open_ports"].update(scan.get("open_ports", {}))
        results["reputation"].update(scan.get("reputation", {}))

    results = format_reputation(results)
    vuln_summary = {ip: detect_vulnerabilities_for_ip(ip, results) for ip in ips}

    display_results = {
        "resolved_ips": ips,
        "open_ports": results["open_ports"],
        "formatted_reputation": results["formatted_reputation"],
        "vuln_summary": vuln_summary
    }
    return render_template_string(INDEX_HTML, result=display_results)

@vuln_bp.route('/upload_csv', methods=['POST'])
def upload_csv():
    uploaded_file = request.files.get('csvfile')
    if not uploaded_file:
        return redirect(url_for('index'))
    content = uploaded_file.read().decode('utf-8')
    reader = csv.DictReader(io.StringIO(content))
    results = {"open_ports": {}, "reputation": {}}
    ips_seen = []

    for row in reader:
        ip = row.get("ip","").strip()
        if not ip:
            continue
        ips_seen.append(ip)
        ports = [int(p.strip()) for p in (row.get("open_ports","") or "").split(";") if p.strip().isdigit()]
        results["open_ports"][ip] = ports
        results["reputation"][ip] = {
            "abuseConfidenceScore": int(row.get("reputation_abuseScore","0") or 0),
            "totalReports": int(row.get("totalReports","0") or 0),
            "countryCode": row.get("countryCode","N/A"),
            "isp": row.get("isp","N/A"),
            "usageType": row.get("usageType","N/A")
        }

    results = format_reputation(results)
    vuln_summary = {ip: detect_vulnerabilities_for_ip(ip, results) for ip in ips_seen}

    display_results = {
        "resolved_ips": ips_seen,
        "open_ports": results["open_ports"],
        "formatted_reputation": results["formatted_reputation"],
        "vuln_summary": vuln_summary
    }
    return render_template_string(INDEX_HTML, result=display_results)

# ------------------ Run ------------------

