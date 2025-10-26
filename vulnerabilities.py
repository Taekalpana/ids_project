# vulnerabilities.py
import socket
from flask import Blueprint, request, render_template_string

vuln_bp = Blueprint('vuln', __name__)

# Demo weak user
users = {"admin": "1234"}

@vuln_bp.route("/login", methods=["GET","POST"])
def login():
    if request.method == "POST":
        u = request.form.get("username")
        p = request.form.get("password")
        if users.get(u) == p:
            return "✅ Login Successful (weak password used)"
        else:
            return "❌ Invalid credentials"
    return render_template_string("""
    <h2>Vulnerable Login</h2>
    <form method="post">
      Username: <input name="username"><br>
      Password: <input name="password" type="password"><br>
      <input type="submit" value="Login">
    </form>""")

@vuln_bp.route("/scan_ports")
def scan_ports():
    target = "127.0.0.1"
    open_ports = []
    for port in range(20,1025):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.3)
            if s.connect_ex((target, port)) == 0:
                open_ports.append(port)
            s.close()
        except:
            pass
    return f"Open ports on {target}: {open_ports}"
