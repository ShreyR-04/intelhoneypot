"""
Fake HTTP Honeypot
Listens on TCP 8080, serves a convincing admin login page.
Captures POST credentials, logs path scans, User-Agents, headers.
Emulates common CMS/router admin panels based on URL path.
"""
import socket
import threading
import logging
import json
import urllib.parse
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import log_event, is_blocked, block_ip

logger = logging.getLogger("honeypot.http")

# Fake pages served at different paths to emulate different software
TRAP_PATHS = {
    "/":            ("WordPress Login",   "wp-login"),
    "/wp-login.php":("WordPress Login",   "wp-login"),
    "/admin":       ("phpMyAdmin",        "phpmyadmin"),
    "/phpmyadmin":  ("phpMyAdmin",        "phpmyadmin"),
    "/login":       ("Admin Panel",       "generic"),
    "/admin/login": ("Admin Panel",       "generic"),
    "/manager":     ("Tomcat Manager",    "tomcat"),
    "/setup.cgi":   ("Router Admin",      "router"),
    "/cgi-bin/login.cgi": ("Router Admin","router"),
    "/console":     ("WebLogic Console",  "weblogic"),
    "/jenkins":     ("Jenkins",           "jenkins"),
}

LOGIN_HTML = """<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<title>{title}</title>
<style>
body{{font-family:Arial,sans-serif;background:#f1f1f1;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}}
.box{{background:#fff;padding:32px;border-radius:4px;box-shadow:0 2px 12px rgba(0,0,0,.15);width:320px}}
h2{{margin:0 0 24px;font-size:20px;color:#23282d}}
label{{display:block;font-size:13px;margin-bottom:4px;color:#444}}
input{{width:100%;padding:8px;border:1px solid #ddd;border-radius:3px;font-size:14px;box-sizing:border-box;margin-bottom:16px}}
button{{width:100%;padding:10px;background:#0073aa;color:#fff;border:none;border-radius:3px;font-size:14px;cursor:pointer}}
button:hover{{background:#005a87}}
.err{{color:#d63638;font-size:13px;margin-bottom:12px}}
</style>
</head>
<body>
<div class="box">
<h2>{title}</h2>
{error}
<form method="POST">
<label>Username</label>
<input type="text" name="log" autocomplete="username">
<label>Password</label>
<input type="password" name="pwd" autocomplete="current-password">
<button type="submit">Log In</button>
</form>
</div>
</body>
</html>"""

ERROR_HTML = '<p class="err">ERROR: Invalid username or password.</p>'

def _status_line(code):
    phrases = {200:"OK", 301:"Moved Permanently", 302:"Found",
               400:"Bad Request", 401:"Unauthorized", 403:"Forbidden",
               404:"Not Found", 405:"Method Not Allowed", 500:"Internal Server Error"}
    return f"HTTP/1.1 {code} {phrases.get(code,'')}\r\n"

def _response(code, body, content_type="text/html; charset=utf-8", extra_headers=""):
    body_bytes = body.encode() if isinstance(body, str) else body
    headers  = _status_line(code)
    headers += "Server: Apache/2.4.57 (Ubuntu)\r\n"
    headers += f"Date: {datetime.utcnow().strftime('%a, %d %b %Y %H:%M:%S GMT')}\r\n"
    headers += f"Content-Type: {content_type}\r\n"
    headers += f"Content-Length: {len(body_bytes)}\r\n"
    headers += "Connection: close\r\n"
    headers += extra_headers
    headers += "\r\n"
    return headers.encode() + body_bytes

def _parse_request(raw: bytes):
    """Parse a raw HTTP request. Returns (method, path, headers_dict, body_bytes)."""
    try:
        header_end = raw.find(b"\r\n\r\n")
        if header_end == -1:
            header_end = raw.find(b"\n\n")
            if header_end == -1:
                return None, None, {}, b""
            sep = 2
        else:
            sep = 4

        header_part = raw[:header_end].decode("utf-8", errors="replace")
        body        = raw[header_end + sep:]

        lines = header_part.split("\n")
        req_line = lines[0].strip().split()
        if len(req_line) < 2:
            return None, None, {}, b""

        method = req_line[0].upper()
        path   = req_line[1]

        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        return method, path, headers, body
    except Exception:
        return None, None, {}, b""

def handle_client(conn, addr):
    ip, port = addr[0], addr[1]

    if is_blocked(ip):
        conn.close()
        return

    try:
        conn.settimeout(10)
        raw = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                break
            raw += chunk
            if b"\r\n\r\n" in raw or b"\n\n" in raw:
                # Check if body is complete
                content_length = 0
                if b"Content-Length:" in raw or b"content-length:" in raw:
                    for line in raw.split(b"\n"):
                        if line.lower().startswith(b"content-length:"):
                            try:
                                content_length = int(line.split(b":", 1)[1].strip())
                            except Exception:
                                pass
                sep = raw.find(b"\r\n\r\n")
                if sep == -1:
                    sep = raw.find(b"\n\n")
                    sep += 2
                else:
                    sep += 4
                if len(raw) >= sep + content_length:
                    break
                if len(raw) > 65536:
                    break

        method, path, headers, body = _parse_request(raw)
        if not method:
            conn.close()
            return

        user_agent  = headers.get("user-agent", "")
        host_header = headers.get("host", "")

        # Normalize path (strip query string for matching)
        clean_path = path.split("?")[0].rstrip("/") or "/"

        logger.info(f"HTTP {method} {path} from {ip} UA={user_agent[:60]}")

        # Log every HTTP probe
        extra = {
            "method": method,
            "path": path,
            "user_agent": user_agent,
            "host": host_header,
            "headers": {k: v for k, v in headers.items()
                        if k not in ("cookie","authorization")},
        }

        # Determine page type
        page_info = TRAP_PATHS.get(clean_path) or TRAP_PATHS.get(clean_path + "/")

        if method == "GET":
            if page_info:
                title, _ = page_info
                html = LOGIN_HTML.format(title=title, error="")
                conn.sendall(_response(200, html))
                log_event(service="http", src_ip=ip, src_port=port,
                          payload=f"GET {path}", extra=extra)
            elif clean_path in ("/robots.txt",):
                conn.sendall(_response(200,
                    "User-agent: *\nDisallow: /admin\nDisallow: /wp-admin\n",
                    "text/plain"))
                log_event(service="http", src_ip=ip, src_port=port,
                          payload=f"GET {path}", extra=extra)
            elif clean_path in ("/favicon.ico",):
                conn.sendall(_response(404, ""))
            else:
                # Unknown path scan — log it
                conn.sendall(_response(302, "",
                    extra_headers="Location: /wp-login.php\r\n"))
                log_event(service="http", src_ip=ip, src_port=port,
                          payload=f"SCAN {path}", extra=extra)

        elif method == "POST":
            # Parse POST body
            body_str = body.decode("utf-8", errors="replace")
            params   = dict(urllib.parse.parse_qsl(body_str))
            username = params.get("log") or params.get("username") or params.get("user") or params.get("email") or ""
            password = params.get("pwd") or params.get("password") or params.get("pass") or ""

            logger.info(f"HTTP login attempt {ip} user={username} pass={password} path={path}")

            extra["post_params"] = {k: v for k, v in params.items()
                                    if k.lower() not in ("pwd","password","pass","secret")}
            extra["post_params"]["password_length"] = len(password)

            log_event(service="http", src_ip=ip, src_port=port,
                      username=username, password=password,
                      payload=f"POST {path}",
                      extra=extra)

            # Serve error page
            if page_info:
                title, _ = page_info
                html = LOGIN_HTML.format(title=title, error=ERROR_HTML)
            else:
                html = LOGIN_HTML.format(title="Admin Login", error=ERROR_HTML)
            conn.sendall(_response(200, html))

        else:
            conn.sendall(_response(405, "Method Not Allowed"))
            log_event(service="http", src_ip=ip, src_port=port,
                      payload=f"{method} {path}", extra=extra)

    except Exception as e:
        logger.debug(f"HTTP handler error {ip}: {e}")
    finally:
        try:
            conn.close()
        except Exception:
            pass

    # Auto-block threshold
    from db import get_conn
    c = get_conn()
    count = c.execute(
        "SELECT COUNT(*) FROM events WHERE src_ip=? AND service='http'", (ip,)
    ).fetchone()[0]
    c.close()
    if count >= 30:
        block_ip(ip, reason="http_threshold")


def start(host="0.0.0.0", port=8080):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(100)
    logger.info(f"Fake HTTP listening on {host}:{port}")
    while True:
        try:
            conn, addr = srv.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
        except Exception as e:
            logger.error(f"HTTP accept error: {e}")
