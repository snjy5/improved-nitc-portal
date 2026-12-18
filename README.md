# Improved NITC Portal

A lightweight LAN session tracker and remote-logout dashboard for the campus captive portal (`http://192.168.40.1:1000`), built with zero external dependencies (Python standard library + SQLite + vanilla JS).

**Core feature**: Remotely log out any active device by queuing a logout command on the server (`POST /api/request`)—the target client picks it up on `/api/pulse`, acknowledges via `POST /api/ack`, and executes `/logout?logout` against its subnet's gateway without needing the original `magic` key.

The gateway only logs out the IP that makes the request, so the logout always runs on the device itself: either in an open browser tab or in the optional [background agent](#background-agent-no-tab-needed).

## Architecture

- **Frontend (`index.html`, `app.js`)**:
  - Single sign-in form using your campus portal username and password.
  - Polls `POST /api/pulse` every **5 seconds** while the tab is open, and immediately when the tab becomes visible, the page is restored, or the network comes back (background tabs are throttled or frozen by browsers).
  - **Inverse watchdog**: If 3 consecutive pulses fail (~9–15s), the browser automatically hits the gateway's `/logout?logout` URL and clears the local session.
  - **Remote logout**: When another device queues a logout, the target tab receives it on `/api/pulse`, acknowledges via `/api/ack`, and navigates to its subnet's gateway `/logout?logout` URL.
  - Optional **Keep this screen awake** toggle (Screen Wake Lock API, available only on HTTPS) for phones left on the dashboard.
- **Backend (`server.py`, `sessions.db`)**:
  - `POST /api/signin`: Verifies your password with the captive portal (`PORTAL_CHECK_URL` → `magic` token → `login_url`), stores a salted `scrypt` verifier in `lan_users` and a bearer token in `lan_devices`. Repeat sign-ins with the same password are verified locally for up to `TRACKER_REVERIFY_SECONDS` (default 7 days) before the portal is consulted again, so the portal sees fewer login attempts. A wrong password is always checked with the portal.
  - `POST /api/pulse`, `/api/request`, `/api/ack`, `/api/signout`: Manages per-user device state (`Online` / `Offline` after 30s without pulses). Accepting a logout request ends that device's tracker session.
  - Derives each device's logout gateway from `PORTAL_GATEWAY_MAP`, falling back to its /24 (`a.b.c.1:1000/logout?logout`).
- **Background agent (`agent/portal_agent.py`)**: optional, stdlib-only script for devices that should honor remote logout with no browser tab open.

## Security notes

- **Credentials are only sent to the portal.** The login form URL the portal redirects to must be on `PORTAL_BASE`'s host or one listed in `PORTAL_ALLOWED_HOSTS`; otherwise sign-in fails rather than posting your password elsewhere. If your portal's login page lives on a different hostname than the gateway, set `PORTAL_ALLOWED_HOSTS`.
- **The tracker host does not stay logged in.** Verifying a password logs the tracker host into the portal as that user; the server logs that session out again right away (`PORTAL_KEEP_SERVER_SESSION=1` disables this). Use a host that does not rely on its own portal login.
- **Failed sign-ins are rate limited** (8 per IP per 5 minutes, 10 per username per 10 minutes). Portal outages do not count.
- **Use TLS.** Without `TRACKER_TLS_CERT`/`TRACKER_TLS_KEY` the password crosses the LAN in cleartext. See [HTTPS and a stable name](#https-and-a-stable-name).
- The service runs as an unprivileged `portal-tracker` user with systemd sandboxing, keeping only the capability to bind low ports.
- The portal's self-signed certificate is not verified (`ssl._create_unverified_context()`), which is why the host check above matters.

## Requirements

- **Python**: Python 3.10+ (uses only the Python standard library; zero `pip` packages required).
- **Operating System**:
  - `server.py` runs on any OS with Python 3.
  - `./install` and `systemd/portal-tracker.service` require Linux with `systemd`.
- **Network**:
  - The host running `server.py` must be on the same LAN and able to reach the captive portal gateway (`192.168.40.1:1000` by default).
  - Clients must be able to reach the host on `TRACKER_PORT` (default `8080`, or `80` when installed via `./install`).
- **Optional**: `avahi-daemon` on Linux if you want clients on the same subnet to access the tracker via `http://portal.local`.

## Quick Start (Development)

```bash
python3 server.py
python3 -m unittest test_server   # Python tests
node test_watch.cjs               # frontend simulation
```

Environment variables:
- `TRACKER_HOST` (default: `0.0.0.0`)
- `TRACKER_PORT` (default: `8080`)
- `TRACKER_DB` (default: `./sessions.db`)
- `TRACKER_TLS_CERT` / `TRACKER_TLS_KEY` (serve HTTPS; set both)
- `TRACKER_REVERIFY_SECONDS` (default: `604800`; how long a local password check is trusted before re-checking the portal)
- `PORTAL_BASE` (default: `http://192.168.40.1:1000`)
- `PORTAL_CHECK_URL` (default: `http://detectportal.firefox.com/canonical.html`)
- `PORTAL_ALLOWED_HOSTS` (comma-separated extra hostnames the portal login form may be served from)
- `PORTAL_GATEWAY_MAP` (e.g. `10.4.0.0/16=http://10.4.0.254:1000,10.8.0.0/20=http://10.8.0.1:1000`; per-subnet gateways when the `.1` /24 rule is wrong)
- `PORTAL_DEVICE_LOGOUT_URL` (optional override for the logout URL)
- `PORTAL_KEEP_SERVER_SESSION` (`1` to keep the tracker host's own portal session after verifying a password)

## Deployment (`systemd`)

Run `./install` to copy the service files to `/home/portal-tracker`, create an unprivileged `portal-tracker` user, and enable `portal-tracker.service` on port `80`. An existing `sessions.db` is preserved.

```bash
./install
```

Configurable via environment variables:
```bash
PORT=8080 INSTALL_DIR=/srv/portal SERVICE_NAME=portal-tracker ./install
PORT=443 TLS_CERT=/etc/portal-tracker/fullchain.pem TLS_KEY=/etc/portal-tracker/privkey.pem ./install
PORTAL_ALLOWED_HOSTS=login.example.edu PORTAL_GATEWAY_MAP="10.4.0.0/16=http://10.4.0.254:1000" ./install
```
The `PORTAL_*` variables set when running `./install` are written into the service unit. The certificate and key must be readable by the `portal-tracker` user.

## HTTPS and a stable name

`portal.local` (mDNS) only works within one subnet and cannot get a trusted certificate. A better setup:

1. Create a DNS `A` record, on a domain you control or via campus DNS, pointing a name such as `portal.example.edu` at the tracker host's private IP. It works from every subnet that can route to the host.
2. Get a certificate for that name with DNS-01 validation (for example `acme.sh --issue --dns ... -d portal.example.edu`), which does not need the host to be reachable from the internet.
3. Install with `TLS_CERT`/`TLS_KEY` as above.

Tradeoffs on HTTPS: browsers block the page from `fetch`-ing the plain-HTTP gateway (mixed content), so the "Sign out" button's background request is skipped and relies on the window it opens. Remote logout, the watchdog and the agent are unaffected because they use top-level navigation or run outside the browser. In return you get an encrypted login and the Screen Wake Lock toggle.

Without a domain, give the host a DHCP reservation and share `http://<ip>:<port>`.

## Background agent (no tab needed)

Run on the device you want to log out remotely, for example a laptop you leave in the hostel:

```bash
python3 agent/portal_agent.py --server https://portal.example.edu --username you
```

It signs in like the dashboard (password from `PORTAL_PASSWORD` or a prompt; only the token is stored, mode `0600`), appears in the dashboard as `agent: <hostname>`, heartbeats every 15 seconds, and when you request a logout it calls the gateway from the device's own IP, then exits. Notes:

- The agent is its own device entry, separate from any browser tab on the same machine. Request the logout on the `agent:` entry.
- Tokens last 8 hours. Set `PORTAL_PASSWORD` to let it sign in again unattended; otherwise it exits when the session expires. Run it under `systemd --user`, Task Scheduler or `tmux` to keep it alive.
- Python 3.10+ only, no packages. Works on Termux for Android.

## Known Limitations

- **Tab must stay open (browser mode)**: JavaScript is paused or frozen when a tab is closed or backgrounded on mobile. The dashboard heartbeats immediately when the tab returns, and the wake-lock toggle (HTTPS) helps phones left on the page. For no-tab operation use the agent.
- **Orphaned gateway sessions**: If a device disconnects from the network without signing out, `server.py` marks it `Offline` after 30s, but cannot force-logout that device's IP on the gateway. It stays active until the gateway's own idle/keepalive timeout expires. The dashboard says so for offline devices. A queued logout runs when the device next heartbeats, until the 8 hour session expires.
- **No "log out when I close the tab"**: browsers cannot tell a closed tab from a reload or navigation on `pagehide`, so such a toggle would log you out of the network every time you refresh. It is deliberately not implemented.
- **mDNS (`.local`)**: Avahi broadcasts `portal.local` only within the same LAN/Wi-Fi subnet. Use the DNS approach above for multi-subnet campuses.
