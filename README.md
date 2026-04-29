# HoneyGrid — Low-Interaction Honeypot System

A pure-Python honeypot with three simulated services, SQLite logging,
a REST API, and a live web dashboard. Zero external dependencies.

## Architecture

```
honeypot/
├── main.py          # Entrypoint — starts all services
├── db.py            # SQLite schema, log_event(), get_stats()
├── fake_ssh.py      # TCP:2222 — emulates OpenSSH 8.9 banner + auth
├── fake_ftp.py      # TCP:2121 — emulates vsftpd 3.0.5
├── fake_http.py     # TCP:8080 — fake WordPress/phpMyAdmin/Tomcat login pages
├── api_server.py    # HTTP:7070 — REST API + serves index.html
├── simulator.py     # Background thread seeding realistic attack data
├── index.html       # Single-page live dashboard (served at localhost:7070/)
├── db/honeypot.db   # SQLite database (auto-created)
└── logs/honeypot.log
```

## Quick Start

```bash
cd honeypot
python3 main.py
```

Then open: http://localhost:7070/

## Services

| Service   | Port | Emulates                        |
|-----------|------|---------------------------------|
| Fake SSH  | 2222 | OpenSSH 8.9p1 Ubuntu            |
| Fake FTP  | 2121 | vsftpd 3.0.5                    |
| Fake HTTP | 8080 | WordPress, phpMyAdmin, Tomcat,  |
|           |      | Jenkins, WebLogic, Router admin |
| REST API  | 7070 | Dashboard + JSON endpoints      |

## REST API Endpoints

| Endpoint                  | Description                          |
|---------------------------|--------------------------------------|
| GET  /                    | Dashboard HTML                       |
| GET  /api/stats           | Aggregate stats (total, by service, top IPs/users/passes) |
| GET  /api/events          | Recent events (params: limit, service, ip) |
| GET  /api/blocked         | Auto-blocked IP list                 |
| POST /api/block           | Manually block an IP {ip, reason}    |
| GET  /api/health          | Health check                         |

## Flags

```bash
python3 main.py             # normal mode with demo simulator
python3 main.py --no-sim    # real deployment: no simulated traffic
python3 main.py --seed-only # just seed historical data, then exit
```

## Dashboard Features

- **Live event feed** — auto-refreshes every 5 seconds
- **Attack timeline** — stacked bar chart by service, last 24h
- **Service split** — doughnut chart SSH / FTP / HTTP
- **Top attacker IPs** — click any IP to filter event table
- **Top usernames & passwords** — most-sprayed credentials
- **Origin countries** — geographic breakdown
- **Blocked IPs** — auto-blocked after threshold crossings
- **Event table** — filterable by service tab, click IP to drill down

## How Auto-Blocking Works

Each service tracks per-IP attempt counts in SQLite:
- SSH  → blocks after 20 attempts
- FTP  → blocks after 15 attempts
- HTTP → blocks after 30 attempts

Blocked IPs are rejected immediately on next connection.
Manual blocking available via POST /api/block.

## Deploying for Real Research

1. Run on a cloud VM with a public IP (DigitalOcean, Linode, Hetzner, etc.)
2. Open ports 22→2222, 21→2121, 80→8080 via iptables redirect:
   ```bash
   sudo iptables -t nat -A PREROUTING -p tcp --dport 22 -j REDIRECT --to-port 2222
   sudo iptables -t nat -A PREROUTING -p tcp --dport 21 -j REDIRECT --to-port 2121
   sudo iptables -t nat -A PREROUTING -p tcp --dport 80 -j REDIRECT --to-port 8080
   ```
3. Run with `--no-sim` flag (no simulated traffic)
4. Keep the dashboard on a non-standard internal port
5. Never allow outbound connections from the honeypot VM

## Legal & Ethical Notice

This system is for authorized security research and education only.
- Deploy only on infrastructure you own or have explicit permission to monitor
- Check local laws on honeypot operation before deploying
- This is a LOW-INTERACTION honeypot — it never executes attacker code
- No real credentials are accepted; all services always deny access
