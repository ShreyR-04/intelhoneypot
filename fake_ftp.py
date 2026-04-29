"""
Fake FTP Honeypot
Listens on TCP 2121, emulates vsftpd 3.0.5 banner.
Accepts USER/PASS, SYST, PWD, LIST, RETR, STOR commands.
Always rejects login, logs every credential pair.
"""
import socket
import threading
import logging
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import log_event, is_blocked, block_ip

logger = logging.getLogger("honeypot.ftp")

BANNER   = b"220 (vsFTPd 3.0.5)\r\n"
GOODBYE  = b"221 Goodbye.\r\n"

RESPONSES = {
    "SYST": b"215 UNIX Type: L8\r\n",
    "FEAT": b"211-Features:\r\n EPRT\r\n EPSV\r\n MDTM\r\n PASV\r\n REST STREAM\r\n SIZE\r\n TVFS\r\n211 End\r\n",
    "PWD":  b'257 "/" is the current directory\r\n',
    "TYPE": b"200 Switching to Binary mode.\r\n",
    "PASV": b"227 Entering Passive Mode (127,0,0,1,200,200).\r\n",
    "LIST": b"150 Here comes the directory listing.\r\n226 Directory send OK.\r\n",
    "NOOP": b"200 NOOP ok.\r\n",
    "QUIT": GOODBYE,
}

def handle_client(conn, addr):
    ip, port = addr[0], addr[1]
    logger.info(f"FTP connection from {ip}:{port}")

    if is_blocked(ip):
        conn.close()
        return

    username = None
    buf = b""

    try:
        conn.sendall(BANNER)

        while True:
            chunk = conn.recv(1024)
            if not chunk:
                break
            buf += chunk

            while b"\n" in buf:
                line, buf = buf.split(b"\n", 1)
                line = line.strip(b"\r\n").decode("utf-8", errors="replace").strip()
                if not line:
                    continue

                parts = line.split(None, 1)
                cmd   = parts[0].upper()
                arg   = parts[1] if len(parts) > 1 else ""

                logger.debug(f"FTP {ip} >> {line}")

                if cmd == "USER":
                    username = arg
                    conn.sendall(b"331 Please specify the password.\r\n")

                elif cmd == "PASS":
                    password = arg
                    logger.info(f"FTP auth attempt {ip} user={username} pass={password}")
                    log_event(
                        service="ftp",
                        src_ip=ip,
                        src_port=port,
                        username=username,
                        password=password,
                        payload=line,
                        extra={"command": "PASS"},
                    )
                    # Slow-down: sleep a bit to waste attacker time
                    import time; time.sleep(0.5)
                    conn.sendall(b"530 Login incorrect.\r\n")
                    username = None

                elif cmd == "QUIT":
                    conn.sendall(GOODBYE)
                    return

                elif cmd in RESPONSES:
                    conn.sendall(RESPONSES[cmd])

                elif cmd in ("RETR", "STOR", "MKD", "RMD", "DELE", "RNFR", "RNTO"):
                    conn.sendall(b"530 Please login with USER and PASS.\r\n")

                elif cmd == "CWD":
                    conn.sendall(b"550 Failed to change directory.\r\n")

                else:
                    conn.sendall(b"500 Unknown command.\r\n")

    except Exception as e:
        logger.debug(f"FTP handler error {ip}: {e}")
    finally:
        try:
            conn.close()
        except Exception:
            pass

    # Auto-block
    from db import get_conn
    c = get_conn()
    count = c.execute(
        "SELECT COUNT(*) FROM events WHERE src_ip=? AND service='ftp'", (ip,)
    ).fetchone()[0]
    c.close()
    if count >= 15:
        block_ip(ip, reason="ftp_threshold")


def start(host="0.0.0.0", port=2121):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(50)
    logger.info(f"Fake FTP listening on {host}:{port}")
    while True:
        try:
            conn, addr = srv.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
        except Exception as e:
            logger.error(f"FTP accept error: {e}")
