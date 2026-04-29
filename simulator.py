"""
Attack Simulator
Seeds the honeypot DB with realistic fake attack data so the dashboard
has something to display immediately. Also runs as a background thread
in demo mode to continuously add new events.
"""
import random
import time
import threading
import os
import sys
from datetime import datetime, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))
from db import log_event, init_db

ATTACKER_IPS = [
    ("185.220.101.47", "Russia", "AS60068 CDN77"),
    ("45.83.64.12",    "China",  "AS4134 ChinaTelecom"),
    ("192.42.116.198", "Netherlands", "AS50163 Privax"),
    ("91.92.251.103",  "Germany","AS9009 M247"),
    ("103.149.87.55",  "India",  "AS45595 PKTELECOM"),
    ("5.188.206.22",   "Russia", "AS57043 NFOrce"),
    ("178.128.85.207", "Singapore","AS14061 DigitalOcean"),
    ("23.239.9.187",   "USA",    "AS63949 Linode"),
    ("51.91.7.5",      "France", "AS16276 OVH"),
    ("134.209.82.29",  "Germany","AS14061 DigitalOcean"),
    ("138.197.148.152","USA",    "AS14061 DigitalOcean"),
    ("159.89.49.230",  "India",  "AS14061 DigitalOcean"),
    ("77.247.110.165", "Netherlands","AS16265 LeaseWeb"),
    ("222.186.174.218","China",  "AS4808 ChinaUnicom"),
    ("212.47.235.82",  "France", "AS12876 Scaleway"),
]

SSH_USERNAMES = ["root","admin","ubuntu","pi","oracle","test","git","user",
                 "deploy","jenkins","nagios","www-data","mysql","postgres",
                 "hadoop","elasticsearch","redis","mongo","docker","vagrant"]

SSH_PASSWORDS = ["123456","password","admin","root","1234","12345","qwerty",
                 "abc123","letmein","welcome","monkey","dragon","master",
                 "password1","123456789","admin123","root123","pass","test",
                 "raspberry","changeme","default","alpine","toor","Pa$$w0rd"]

FTP_USERNAMES = ["anonymous","ftp","admin","user","ftpuser","upload","backup",
                 "test","guest","www","data","files","transfer","sync"]

FTP_PASSWORDS = ["anonymous","ftp@","","admin","password","123456","ftp",
                 "backup","transfer","guest","anonymous@","user@domain.com"]

HTTP_PATHS = ["/wp-login.php", "/admin", "/phpmyadmin", "/login",
              "/manager", "/console", "/jenkins", "/setup.cgi",
              "/admin/login", "/cgi-bin/login.cgi",
              "/.env", "/config.php", "/wp-config.php.bak",
              "/backup.zip", "/db.sql", "/.git/config",
              "/api/v1/users", "/actuator", "/solr/admin"]

HTTP_USERNAMES = ["admin","administrator","root","user","test","guest","wp-admin",
                  "tomcat","manager","admin@admin.com","admin@example.com",
                  "webmaster","support","info"]

HTTP_PASSWORDS = SSH_PASSWORDS + ["admin@123","Admin1234!","P@ssw0rd",
                                   "Welcome1","company123","Summer2023!"]

USER_AGENTS = [
    "Mozilla/5.0 (compatible; Googlebot/2.1)",
    "python-requests/2.28.2",
    "curl/7.81.0",
    "Masscan/1.3",
    "zgrab/0.x",
    "Go-http-client/1.1",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36",
    "sqlmap/1.7.8",
    "Nuclei - Open-source project",
    "WPScan v3.8.24",
    "Nikto/2.1.6",
    "libwww-perl/6.68",
]

def _pick(lst):
    return random.choice(lst)

def _ip():
    ip_data = random.choice(ATTACKER_IPS)
    return ip_data  # (ip, country, asn)

def simulate_ssh_attack():
    ip_data = _ip()
    ip, country, asn = ip_data
    port = random.randint(32768, 65535)
    attempts = random.randint(1, 8)
    for _ in range(attempts):
        log_event(
            service="ssh",
            src_ip=ip, src_port=port,
            username=_pick(SSH_USERNAMES),
            password=_pick(SSH_PASSWORDS),
            payload=f"SSH-2.0-libssh_0.9.{random.randint(1,6)}",
            extra={"method": "password", "client_banner": f"SSH-2.0-libssh_0.9.{random.randint(1,6)}"},
            country=country, asn=asn,
        )

def simulate_ftp_attack():
    ip_data = _ip()
    ip, country, asn = ip_data
    port = random.randint(32768, 65535)
    log_event(
        service="ftp",
        src_ip=ip, src_port=port,
        username=_pick(FTP_USERNAMES),
        password=_pick(FTP_PASSWORDS),
        payload="PASS attempt",
        extra={"command": "PASS"},
        country=country, asn=asn,
    )

def simulate_http_attack():
    ip_data = _ip()
    ip, country, asn = ip_data
    port = random.randint(32768, 65535)
    path = _pick(HTTP_PATHS)
    ua   = _pick(USER_AGENTS)

    # Some are credential attempts, some are path scans
    is_login = path in ["/wp-login.php","/admin","/phpmyadmin","/login",
                        "/manager","/console","/jenkins","/admin/login"]
    if is_login and random.random() > 0.4:
        log_event(
            service="http",
            src_ip=ip, src_port=port,
            username=_pick(HTTP_USERNAMES),
            password=_pick(HTTP_PASSWORDS),
            payload=f"POST {path}",
            extra={"method": "POST", "path": path, "user_agent": ua,
                   "host": "192.168.1.1"},
            country=country, asn=asn,
        )
    else:
        log_event(
            service="http",
            src_ip=ip, src_port=port,
            payload=f"GET {path}",
            extra={"method": "GET", "path": path, "user_agent": ua,
                   "host": "192.168.1.1"},
            country=country, asn=asn,
        )

def seed_historical(days=3, events_per_day=80):
    """Seed past N days of attack data with realistic timestamps."""
    import sqlite3
    from db import DB_PATH, get_conn
    
    print(f"Seeding {days * events_per_day} historical events...")
    now = datetime.utcnow()
    
    conn = get_conn()
    rows = []
    for d in range(days, 0, -1):
        base = now - timedelta(days=d)
        for _ in range(events_per_day):
            # Random timestamp within this day
            offset_secs = random.randint(0, 86400)
            ts = (base + timedelta(seconds=offset_secs)).isoformat()
            
            service = random.choices(["ssh","ftp","http"], weights=[45,20,35])[0]
            ip_data = _ip()
            ip, country, asn = ip_data
            
            if service == "ssh":
                row = (ts, "ssh", ip, random.randint(32768,65535),
                       _pick(SSH_USERNAMES), _pick(SSH_PASSWORDS),
                       "SSH-2.0-libssh_0.9.3", None, 0, country, asn)
            elif service == "ftp":
                row = (ts, "ftp", ip, random.randint(32768,65535),
                       _pick(FTP_USERNAMES), _pick(FTP_PASSWORDS),
                       "PASS attempt", None, 0, country, asn)
            else:
                path = _pick(HTTP_PATHS)
                is_post = path in ["/wp-login.php","/admin","/login"] and random.random()>0.4
                row = (ts, "http", ip, random.randint(32768,65535),
                       _pick(HTTP_USERNAMES) if is_post else None,
                       _pick(HTTP_PASSWORDS) if is_post else None,
                       f"{'POST' if is_post else 'GET'} {path}",
                       None, 0, country, asn)
            rows.append(row)
    
    conn.executemany("""
        INSERT INTO events
            (ts,service,src_ip,src_port,username,password,payload,extra,success,country,asn)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)
    """, rows)
    conn.commit()
    conn.close()
    print(f"Seeded {len(rows)} historical events.")


def run_live_simulation(interval_range=(2, 8)):
    """Continuously generate attack events in background."""
    services = [simulate_ssh_attack, simulate_ftp_attack, simulate_http_attack]
    weights  = [45, 20, 35]
    while True:
        fn = random.choices(services, weights=weights)[0]
        fn()
        time.sleep(random.uniform(*interval_range))


def start_background(interval_range=(3, 10)):
    t = threading.Thread(target=run_live_simulation, args=(interval_range,), daemon=True)
    t.start()
    return t


if __name__ == "__main__":
    init_db()
    seed_historical(days=3, events_per_day=100)
    print("Seeding complete. Running live simulation (Ctrl+C to stop)...")
    run_live_simulation(interval_range=(1, 3))
