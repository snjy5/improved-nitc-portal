# Improved NITC Portal

A lightweight LAN session tracker and remote-logout dashboard for the campus captive portal (`http://192.168.40.1:1000`), built with zero external dependencies (Python standard library + SQLite + vanilla JS).

**Core feature**: Remotely log out any active device by queuing a logout command on the server (`POST /api/request`)—the target client picks it up on `/api/pulse`, acknowledges via `POST /api/ack`, and executes `/logout?logout` against its subnet's gateway without needing the original `magic` key.

## Architecture

- **Frontend (`index.html`, `app.js`)**:
  - Single sign-in form using your campus portal username and password.
  - Polls `POST /api/pulse` every **5 seconds** while the tab is open.
  - **Inverse watchdog**: If 2 consecutive pulses fail (~6–10s), the browser automatically hits the gateway's `/logout?logout` URL and clears the local session.
  - **Remote logout**: When another device queues a logout (`POST /api/request`), the target tab receives it on `/api/pulse`, acknowledges via `/api/ack`, and navigates to its subnet's gateway `/logout?logout` URL.
- **Backend (`server.py`, `sessions.db`)**:
  - `POST /api/signin`: Authenticates against the captive portal (`PORTAL_CHECK_URL` → `magic` token → `login_url`), then stores a salted `scrypt` verifier in `lan_users` and a bearer token in `lan_devices`.
  - `POST /api/pulse`, `/api/request`, `/api/ack`, `/api/signout`: Manages per-user device state (`Online` / `Offline` after 30s without pulses).
  - Derives each device's logout gateway from its IPv4 subnet (`a.b.c.1:1000/logout?logout`).

## Requirements

- **Python**: Python 3.10+ (uses only the Python standard library; zero `pip` packages required).
- **Operating System**:
  - `server.py` runs on any OS with Python 3.
  - `./install` and `systemd/portal-tracker.service` require Linux with `systemd`.
- **Network**:
  - The host running `server.py` must be on the same LAN and able to reach the captive portal gateway (`192.168.40.1:1000` by default).
  - Client browsers must be able to reach the host on `TRACKER_PORT` (default `8080`, or `80` when installed via `./install`).
- **Privileges**: Root/`sudo` (or `cap_net_bind_service` on `python3`) is required only if binding to port `80`.
- **Optional**: `avahi-daemon` on Linux if you want clients on the same subnet to access the tracker via `http://portal.local`.

## Quick Start (Development)

```bash
python3 server.py
```

Environment variables:
- `TRACKER_HOST` (default: `0.0.0.0`)
- `TRACKER_PORT` (default: `8080`)
- `TRACKER_DB` (default: `./sessions.db`)
- `PORTAL_BASE` (default: `http://192.168.40.1:1000`)
- `PORTAL_CHECK_URL` (default: `http://detectportal.firefox.com/canonical.html`)
- `PORTAL_DEVICE_LOGOUT_URL` (optional override for the logout URL)

## Deployment (`systemd`)

Run `./install` to copy the project to `/home/portal-tracker` and enable `portal-tracker.service` on port `80`:

```bash
./install
```

Configurable via environment variables:
```bash
PORT=8080 INSTALL_DIR=/srv/portal SERVICE_NAME=portal-tracker ./install
```

## Known Limitations

- **Tab must stay open**: Browser JavaScript is paused/stopped when a tab is closed or backgrounded on mobile, so remote logout only executes while the tab is active.
- **Orphaned gateway sessions**: If a client closes the browser or disconnects from the network without signing out, `server.py` marks the device `Offline` after 30s, but cannot force-logout that device's IP on the gateway—it stays active on the gateway until the gateway's own idle/keepalive timeout expires.
- **mDNS (`.local`)**: Avahi broadcasts `portal.local` only within the same LAN/Wi-Fi subnet.
