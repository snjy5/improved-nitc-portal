# LAN device dashboard

Run `python3 tracker/server.py` and open a printed LAN address.
Set TRACKER_TLS_CERT and TRACKER_TLS_KEY to trusted certificate and key
files before using passwords over a shared LAN. Default port is 8080.

First sign-in claims a local username. Later visits require the same password.
Use a dedicated password. SQLite stores a salted scrypt verifier. The app
does not check college credentials. Earlier LAN profiles are reused.
Legacy tables remain untouched and may contain sensitive data.

Each sign-in opens an eight-hour dashboard session. The browser checks in
every five seconds while running. Offline requests wait until the tab
returns within that session. Network logout navigates the target browser
to PORTAL_BASE/logout?logout or PORTAL_DEVICE_LOGOUT_URL. Delivery does
not confirm network logout.

Run `python3 -B -m unittest tracker.test_server` and `node tracker/test_watch.cjs`.
