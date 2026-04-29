"""
Fake SSH Honeypot
Listens on TCP 2222, emulates OpenSSH banner, accepts any credentials
(always fails), logs every attempt.

Uses raw sockets — no paramiko needed — to parse the SSH version/ident
string and optionally a minimal username extraction from SSH_MSG_USERAUTH_REQUEST.
"""
import socket
import threading
import logging
import struct
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import log_event, is_blocked, block_ip

logger = logging.getLogger("honeypot.ssh")

SSH_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6\r\n"

# Minimal SSH packet helpers
def _read_packet(sock):
    """Read one SSH binary packet; return payload bytes or None on error."""
    try:
        raw_len = _recv_exact(sock, 4)
        if not raw_len:
            return None
        pkt_len = struct.unpack(">I", raw_len)[0]
        if pkt_len > 35000:
            return None
        rest = _recv_exact(sock, pkt_len)
        if not rest:
            return None
        pad_len = rest[0]
        payload = rest[1: pkt_len - pad_len]
        return payload
    except Exception:
        return None

def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        try:
            chunk = sock.recv(n - len(buf))
        except Exception:
            return None
        if not chunk:
            return None
        buf += chunk
    return buf

def _send_packet(sock, payload: bytes):
    """Send a minimal SSH binary packet (no encryption)."""
    pad_len = 8 - ((5 + len(payload)) % 8)
    if pad_len < 4:
        pad_len += 8
    pkt_len = 1 + len(payload) + pad_len
    header = struct.pack(">IB", pkt_len, pad_len)
    padding = os.urandom(pad_len)
    sock.sendall(header + payload + padding)

def _read_string(data, offset):
    """Parse SSH string (4-byte length prefix) from data at offset."""
    if offset + 4 > len(data):
        return None, offset
    length = struct.unpack(">I", data[offset:offset+4])[0]
    offset += 4
    if offset + length > len(data):
        return None, offset
    return data[offset:offset+length].decode("utf-8", errors="replace"), offset + length

SSH_MSG_DISCONNECT          = 1
SSH_MSG_KEXINIT             = 20
SSH_MSG_NEWKEYS             = 21
SSH_MSG_SERVICE_REQUEST     = 5
SSH_MSG_SERVICE_ACCEPT      = 6
SSH_MSG_USERAUTH_REQUEST    = 50
SSH_MSG_USERAUTH_FAILURE    = 51

def _build_kexinit():
    """Build a minimal SSH_MSG_KEXINIT payload."""
    cookie = os.urandom(16)
    def namelist(names):
        enc = ",".join(names).encode()
        return struct.pack(">I", len(enc)) + enc
    payload = bytes([SSH_MSG_KEXINIT]) + cookie
    payload += namelist(["curve25519-sha256"])              # kex
    payload += namelist(["ssh-rsa","ssh-ed25519"])          # host key
    payload += namelist(["aes128-ctr","aes256-ctr"])        # enc c2s
    payload += namelist(["aes128-ctr","aes256-ctr"])        # enc s2c
    payload += namelist(["hmac-sha2-256"])                  # mac c2s
    payload += namelist(["hmac-sha2-256"])                  # mac s2c
    payload += namelist(["none"])                           # comp c2s
    payload += namelist(["none"])                           # comp s2c
    payload += namelist([])                                 # lang c2s
    payload += namelist([])                                 # lang s2c
    payload += struct.pack(">?I", False, 0)                 # first-kex-follows, reserved
    return payload

def handle_client(conn, addr):
    ip, port = addr[0], addr[1]
    logger.info(f"SSH connection from {ip}:{port}")

    if is_blocked(ip):
        logger.info(f"Blocked IP {ip} tried SSH")
        conn.close()
        return

    username, password, client_banner = None, None, None
    try:
        # Exchange banners
        conn.sendall(SSH_BANNER)
        client_banner_raw = b""
        while b"\n" not in client_banner_raw:
            chunk = conn.recv(256)
            if not chunk:
                return
            client_banner_raw += chunk
        client_banner = client_banner_raw.strip().decode("utf-8", errors="replace")
        logger.debug(f"Client banner: {client_banner}")

        # Send our KEXINIT
        _send_packet(conn, _build_kexinit())

        # Read packets until we get a USERAUTH_REQUEST (msg type 50)
        # We won't implement real kex — just drain until we see something useful
        # Real SSH clients will eventually send USERAUTH after kex negotiation fails;
        # some scanners send it right away.
        for _ in range(30):
            pkt = _read_packet(conn)
            if pkt is None:
                break
            if len(pkt) == 0:
                continue
            msg_type = pkt[0]

            if msg_type == SSH_MSG_USERAUTH_REQUEST:
                # byte      SSH_MSG_USERAUTH_REQUEST
                # string    user name in ISO-10646 UTF-8 encoding [RFC3629]
                # string    service name in US-ASCII
                # string    method name in US-ASCII
                # ....      method specific fields
                offset = 1
                username, offset = _read_string(pkt, offset)
                _service, offset = _read_string(pkt, offset)
                method,   offset = _read_string(pkt, offset)
                if method == "password":
                    offset += 1  # boolean
                    password, _ = _read_string(pkt, offset)

                logger.info(f"SSH auth attempt {ip} user={username} pass={password} method={method}")
                log_event(
                    service="ssh",
                    src_ip=ip,
                    src_port=port,
                    username=username,
                    password=password,
                    payload=client_banner,
                    extra={"method": method, "client_banner": client_banner},
                )

                # Always deny
                failure = bytes([SSH_MSG_USERAUTH_FAILURE])
                failure += struct.pack(">I", 8) + b"password"   # allowed methods
                failure += bytes([0])                            # partial success = false
                _send_packet(conn, failure)

            elif msg_type == SSH_MSG_DISCONNECT:
                break

        # If we never got a USERAUTH, still log the connection
        if username is None:
            log_event(
                service="ssh",
                src_ip=ip,
                src_port=port,
                payload=client_banner,
                extra={"note": "banner-only probe"},
            )

    except Exception as e:
        logger.debug(f"SSH handler error {ip}: {e}")
    finally:
        try:
            conn.close()
        except Exception:
            pass

    # Auto-block after many attempts
    from db import get_conn
    conn2 = get_conn()
    count = conn2.execute(
        "SELECT COUNT(*) FROM events WHERE src_ip=? AND service='ssh'", (ip,)
    ).fetchone()[0]
    conn2.close()
    if count >= 20:
        block_ip(ip, reason="ssh_threshold")


def start(host="0.0.0.0", port=2222):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, port))
    srv.listen(50)
    logger.info(f"Fake SSH listening on {host}:{port}")
    while True:
        try:
            conn, addr = srv.accept()
            t = threading.Thread(target=handle_client, args=(conn, addr), daemon=True)
            t.start()
        except Exception as e:
            logger.error(f"SSH accept error: {e}")
