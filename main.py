"""
Honeypot Main Entrypoint
Starts all services in daemon threads:
  - Fake SSH  on port 2222
  - Fake FTP  on port 2121
  - Fake HTTP on port 8080
  - REST API  on port 7070  (+ serves index.html at /)
  - Live attack simulator (background thread, generates realistic data)

Usage:
  python3 main.py [--no-sim] [--seed-only]

Flags:
  --no-sim     Don't run background attack simulator (real deployment mode)
  --seed-only  Just seed historical data and exit
"""
import sys
import os
import threading
import logging
import time
import signal

# Ensure db and logs dirs exist BEFORE logging setup
os.makedirs(os.path.join(os.path.dirname(__file__), "db"),   exist_ok=True)
os.makedirs(os.path.join(os.path.dirname(__file__), "logs"), exist_ok=True)

# Setup logging
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(levelname)-7s  %(name)s  %(message)s",
    datefmt="%H:%M:%S",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler(
            os.path.join(os.path.dirname(__file__), "logs", "honeypot.log"),
            encoding="utf-8",
        ),
    ],
)

logger = logging.getLogger("honeypot.main")

from db        import init_db
from simulator import seed_historical, start_background
import fake_ssh
import fake_ftp
import fake_http
import api_server

def _thread(fn, name, *args, **kwargs):
    t = threading.Thread(target=fn, args=args, kwargs=kwargs, name=name, daemon=True)
    t.start()
    return t

def main():
    no_sim    = "--no-sim"    in sys.argv
    seed_only = "--seed-only" in sys.argv

    logger.info("Initializing database...")
    init_db()

    # Seed historical data if DB is empty
    from db import get_conn
    c = get_conn()
    total = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    c.close()

    if total == 0:
        logger.info("Empty database — seeding 3 days of historical attack data...")
        seed_historical(days=3, events_per_day=120)
    else:
        logger.info(f"Database has {total} existing events, skipping seed.")

    if seed_only:
        logger.info("--seed-only flag set. Exiting.")
        return

    logger.info("Starting honeypot services...")

    # Start honeypot listeners
    _thread(fake_ssh.start,  "ssh-honeypot",  port=2222)
    _thread(fake_ftp.start,  "ftp-honeypot",  port=2121)
    _thread(fake_http.start, "http-honeypot", port=8080)

    time.sleep(0.3)  # Let sockets bind

    # Start API / dashboard server
    _thread(api_server.start, "api-server", port=7070)

    time.sleep(0.3)

    # Start live simulator (unless in real deployment mode)
    if not no_sim:
        logger.info("Starting live attack simulator (demo mode)...")
        start_background(interval_range=(2, 6))

    logger.info("=" * 60)
    logger.info("  HONEYGRID — HONEYPOT SYSTEM RUNNING")
    logger.info("")
    logger.info("  HONEYPOT SERVICES (victims):")
    logger.info("    Fake SSH   -> tcp://0.0.0.0:2222  (OpenSSH 8.9 emulation)")
    logger.info("    Fake FTP   -> tcp://0.0.0.0:2121  (vsftpd 3.0.5 emulation)")
    logger.info("    Fake HTTP  -> http://0.0.0.0:8080 (WordPress/phpMyAdmin/etc)")
    logger.info("")
    logger.info("  DASHBOARD + API:")
    logger.info("    Dashboard  -> http://localhost:7070/")
    logger.info("    API Stats  -> http://localhost:7070/api/stats")
    logger.info("    API Events -> http://localhost:7070/api/events?limit=100")
    logger.info("    Blocked    -> http://localhost:7070/api/blocked")
    logger.info("")
    logger.info("  ATTACKER LABS (send real attempts to honeypot):")
    logger.info("    SSH Lab    -> http://localhost:7070/lab/ssh")
    logger.info("    FTP Lab    -> http://localhost:7070/lab/ftp")
    logger.info("    HTTP Lab   -> http://localhost:7070/lab/http")
    logger.info("=" * 60)

    # Keep alive
    def _sighandler(sig, frame):
        logger.info("Shutting down honeypot...")
        sys.exit(0)

    signal.signal(signal.SIGINT,  _sighandler)
    signal.signal(signal.SIGTERM, _sighandler)

    while True:
        time.sleep(5)

if __name__ == "__main__":
    main()
