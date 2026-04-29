"""
Honeypot REST API + Proxy Endpoints
Serves the dashboard, attacker lab pages, and proxies real attack
attempts from the browser to the running honeypot TCP services.

New endpoints:
  POST /proxy/ssh      — make a real SSH connection attempt
  POST /proxy/ftp      — make a real FTP login attempt
  POST /proxy/http     — make a real HTTP request to fake_http
  GET  /lab/ssh        — SSH attacker lab page
  GET  /lab/ftp        — FTP attacker lab page
  GET  /lab/http       — HTTP attacker lab page
"""
import json, logging, os, sys, socket, time, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs
import struct

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import get_recent_events, get_stats, block_ip, get_conn

logger = logging.getLogger("honeypot.api")

CORS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
}

DIR = os.path.dirname(__file__)

def _jdump(obj): return json.dumps(obj, default=str).encode()

# ── proxy helpers ──────────────────────────────────────────────────────────

def proxy_ssh(username: str, password: str, host="127.0.0.1", port=2222) -> dict:
    """Open a real TCP connection to fake_ssh, send SSH banner + USERAUTH packet."""
    log = []
    try:
        s = socket.create_connection((host, port), timeout=6)
        log.append({"dir": "recv", "data": ""})

        # recv server banner
        banner = b""
        while b"\n" not in banner:
            banner += s.recv(256)
        log[0]["data"] = banner.strip().decode("utf-8", errors="replace")

        # send client banner
        client_banner = b"SSH-2.0-AttackerLab_1.0\r\n"
        s.sendall(client_banner)
        log.append({"dir": "send", "data": client_banner.strip().decode()})

        # recv server KEXINIT packet (drain it)
        time.sleep(0.15)
        try:
            raw_len = _recv_exact(s, 4)
            if raw_len:
                pkt_len = struct.unpack(">I", raw_len)[0]
                if 0 < pkt_len < 35000:
                    _recv_exact(s, pkt_len)
                    log.append({"dir": "recv", "data": f"[SSH_MSG_KEXINIT — {pkt_len} bytes]"})
        except Exception:
            pass

        # build minimal SSH_MSG_USERAUTH_REQUEST
        def ssh_str(s): return struct.pack(">I", len(s)) + s.encode()
        payload = (
            bytes([50])               # SSH_MSG_USERAUTH_REQUEST
            + ssh_str(username)       # username
            + ssh_str("ssh-connection")
            + ssh_str("password")
            + bytes([0])              # FALSE (not changing password)
            + ssh_str(password)
        )
        pad_len = 8 - ((5 + len(payload)) % 8)
        if pad_len < 4: pad_len += 8
        pkt = struct.pack(">IB", 1 + len(payload) + pad_len, pad_len) + payload + os.urandom(pad_len)
        s.sendall(pkt)
        log.append({"dir": "send", "data": f"SSH_MSG_USERAUTH_REQUEST user={username} pass={password}"})

        # recv response
        time.sleep(0.3)
        try:
            raw_len = _recv_exact(s, 4)
            if raw_len:
                pkt_len = struct.unpack(">I", raw_len)[0]
                if 0 < pkt_len < 35000:
                    resp = _recv_exact(s, pkt_len)
                    if resp and resp[0] == 51:
                        log.append({"dir": "recv", "data": "SSH_MSG_USERAUTH_FAILURE — authentication denied"})
                    elif resp:
                        log.append({"dir": "recv", "data": f"[msg_type={resp[0]}]"})
        except Exception:
            pass

        s.close()
        return {"success": False, "log": log, "result": "Authentication failed (as expected — honeypot never grants access)"}
    except ConnectionRefusedError:
        return {"error": "SSH honeypot not running. Start main.py first.", "log": log}
    except Exception as e:
        return {"error": str(e), "log": log}


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk: return None
        buf += chunk
    return buf


def proxy_ftp(username: str, password: str, host="127.0.0.1", port=2121) -> dict:
    """Open a real TCP connection to fake_ftp, run USER/PASS."""
    log = []
    try:
        s = socket.create_connection((host, port), timeout=6)
        s.settimeout(4)

        def recv_line():
            buf = b""
            while b"\n" not in buf:
                buf += s.recv(512)
            return buf.strip().decode("utf-8", errors="replace")

        def send_cmd(cmd):
            s.sendall((cmd + "\r\n").encode())
            log.append({"dir": "send", "data": cmd})

        banner = recv_line()
        log.append({"dir": "recv", "data": banner})

        send_cmd(f"USER {username}")
        r = recv_line()
        log.append({"dir": "recv", "data": r})

        send_cmd(f"PASS {password}")
        time.sleep(0.6)   # fake_ftp deliberate delay
        r = recv_line()
        log.append({"dir": "recv", "data": r})
        result = "Login rejected" if "530" in r else r

        send_cmd("QUIT")
        try:
            log.append({"dir": "recv", "data": recv_line()})
        except Exception:
            pass
        s.close()
        return {"success": False, "log": log, "result": result}
    except ConnectionRefusedError:
        return {"error": "FTP honeypot not running. Start main.py first.", "log": log}
    except Exception as e:
        return {"error": str(e), "log": log}


def proxy_http(method: str, path: str, username: str, password: str,
               extra_headers: dict, host="127.0.0.1", port=8080) -> dict:
    """Send a real HTTP request to fake_http."""
    log = []
    try:
        body = ""
        if method == "POST":
            import urllib.parse
            body = urllib.parse.urlencode({"log": username, "pwd": password,
                                           "username": username, "password": password})

        s = socket.create_connection((host, port), timeout=6)
        req_lines = [
            f"{method} {path} HTTP/1.1",
            f"Host: {host}",
            "User-Agent: " + extra_headers.get("User-Agent", "AttackerLab/1.0"),
            "Content-Type: application/x-www-form-urlencoded",
            f"Content-Length: {len(body)}",
            "Connection: close",
        ]
        for k, v in extra_headers.items():
            if k != "User-Agent":
                req_lines.append(f"{k}: {v}")
        raw = "\r\n".join(req_lines) + "\r\n\r\n" + body
        s.sendall(raw.encode())
        log.append({"dir": "send", "data": raw[:600]})

        resp = b""
        s.settimeout(4)
        try:
            while True:
                chunk = s.recv(4096)
                if not chunk: break
                resp += chunk
        except Exception:
            pass
        s.close()

        resp_str = resp.decode("utf-8", errors="replace")
        status_line = resp_str.split("\r\n")[0] if resp_str else "no response"
        log.append({"dir": "recv", "data": resp_str[:1200]})
        return {"success": False, "log": log, "result": status_line,
                "body_preview": resp_str[resp_str.find("\r\n\r\n")+4:][:800] if "\r\n\r\n" in resp_str else ""}
    except ConnectionRefusedError:
        return {"error": "HTTP honeypot not running. Start main.py first.", "log": log}
    except Exception as e:
        return {"error": str(e), "log": log}


# ── HTML page loader ───────────────────────────────────────────────────────

def _page(name):
    p = os.path.join(DIR, name)
    if os.path.exists(p):
        with open(p, "rb") as f: return f.read()
    return b"<h1>Page not found: " + name.encode() + b"</h1>"


# ── handler ───────────────────────────────────────────────────────────────

class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args): logger.debug(fmt % args)

    def _send(self, code, data, ctype="application/json"):
        body = _jdump(data) if not isinstance(data, bytes) else data
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", len(body))
        for k, v in CORS.items(): self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self.send_response(204)
        for k, v in CORS.items(): self.send_header(k, v)
        self.end_headers()

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        qs = parse_qs(parsed.query)

        # ── API ──
        if path == "/api/stats":
            self._send(200, get_stats())
        elif path == "/api/events":
            self._send(200, get_recent_events(
                limit=int(qs.get("limit",["200"])[0]),
                service=qs.get("service",[None])[0],
                ip=qs.get("ip",[None])[0]))
        elif path == "/api/blocked":
            c = get_conn()
            rows = [dict(r) for r in c.execute("SELECT * FROM blocked_ips ORDER BY blocked_at DESC").fetchall()]
            c.close()
            self._send(200, rows)
        elif path == "/api/health":
            self._send(200, {"status": "ok", "services": {"ssh": 2222, "ftp": 2121, "http": 8080}})

        # ── Lab pages ──
        elif path == "/lab/ssh":
            self._send(200, _page("lab_ssh.html"), "text/html; charset=utf-8")
        elif path == "/lab/ftp":
            self._send(200, _page("lab_ftp.html"), "text/html; charset=utf-8")
        elif path == "/lab/http":
            self._send(200, _page("lab_http.html"), "text/html; charset=utf-8")

        # ── Dashboard ──
        elif path in ("", "/"):
            self._send(200, _page("index.html"), "text/html; charset=utf-8")
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/")
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length) if length else b""
        try:
            data = json.loads(body) if body else {}
        except Exception:
            data = {}

        if path == "/api/block":
            ip = data.get("ip","").strip()
            if ip:
                block_ip(ip, data.get("reason","manual"))
                self._send(200, {"blocked": ip})
            else:
                self._send(400, {"error": "missing ip"})

        # ── Proxy endpoints ──
        elif path == "/proxy/ssh":
            result = proxy_ssh(data.get("username","root"), data.get("password",""))
            self._send(200, result)

        elif path == "/proxy/ftp":
            result = proxy_ftp(data.get("username","anonymous"), data.get("password",""))
            self._send(200, result)

        elif path == "/proxy/http":
            result = proxy_http(
                data.get("method","GET"), data.get("path","/"),
                data.get("username",""), data.get("password",""),
                data.get("headers",{}))
            self._send(200, result)

        else:
            self._send(404, {"error": "not found"})


def start(host="0.0.0.0", port=7070):
    srv = HTTPServer((host, port), Handler)
    logger.info(f"API + Lab server on http://{host}:{port}")
    logger.info(f"  Dashboard  -> http://localhost:{port}/")
    logger.info(f"  SSH Lab    -> http://localhost:{port}/lab/ssh")
    logger.info(f"  FTP Lab    -> http://localhost:{port}/lab/ftp")
    logger.info(f"  HTTP Lab   -> http://localhost:{port}/lab/http")
    srv.serve_forever()
