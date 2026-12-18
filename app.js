"use strict";
const PULSE_MS = 5000;
const MISS_LIMIT = 3;          // Consecutive failed pulses before the inverse watchdog fires.
const PULSE_TIMEOUT_MS = 3000;
const SIGNIN_TIMEOUT_MS = 30000; // The server may make several portal requests while verifying.
const el = id => document.getElementById(id);
const notice = text => { el("notice").textContent = text; };
function read(key) {
  try { return localStorage.getItem(key); } catch { return null; }
}
function store(key, value) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch { /* Native navigation still works without browser storage. */ }
}
const date = seconds => new Date(seconds * 1000).toLocaleString();
let token = read("lanAuth");
let timer;
let pulsing = false;
let wakeLock = null;
function setToken(value) {
  clearTimeout(timer);
  token = value;
  store("lanAuth", value);
  el("login").hidden = !!value;
  el("dashboard").hidden = !value;
  el("list").replaceChildren();
  el("who").textContent = "My devices";
  notice("");
  syncWakeLock();
}
async function call(path, body = {}, timeout = PULSE_TIMEOUT_MS) {
  const active = token;
  const headers = {"Content-Type":"application/json"};
  if (token) headers.Authorization = "Bearer " + token;
  const response = await fetch("/api/" + path, {
    method:"POST", headers, body:JSON.stringify(body), signal:AbortSignal.timeout(timeout)
  });
  const result = await response.json();
  if (active !== token) throw new Error("Session changed.");
  if (response.status === 401 && token) setToken(null);
  if (!response.ok) throw new Error(result.error || "Tracker unavailable.");
  return result;
}
function textNode(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}
function describe(agent) {
  if (/portal-agent/.test(agent)) return "Background agent";
  const browser = /Edg/.test(agent) ? "Edge" : /Firefox|FxiOS/.test(agent) ? "Firefox"
    : /Chrome|CriOS/.test(agent) ? "Chrome" : /Safari/.test(agent) ? "Safari" : "Browser";
  const os = agent.match(/Android|iPhone|iPad|Windows|Macintosh|Linux|CrOS/)?.[0];
  return [browser, os].filter(Boolean).join(" on ");
}
function render(device, state) {
  const row = document.createElement("article");
  const age = state.now - device.seen;
  const ended = device.ended || state.now >= device.created + state.ttl;
  const status = device.ended ? "Signed out" : ended ? "Expired" : age < 30 ? "Online" : "Offline";
  const title = [device.label, describe(device.agent), device.id === state.current ? "This browser" : ""];
  row.append(textNode("strong", title.filter(Boolean).join(" · ")),
    textNode("p", status + " · " + device.ip + " · #" + device.id.slice(0,8)),
    textNode("p", "Signed in " + date(device.created) + " · Last seen " + date(device.seen)));
  row.title = device.agent;
  if (device.delivered) row.append(textNode("p","Request received " + date(device.delivered) + " · Network logout unverified"));
  else if (device.requested && !ended) row.append(textNode("p", status === "Offline"
    ? "Logout queued · runs when this device next opens the tracker"
    : "Logout queued"));
  if (status === "Offline" && !device.requested) {
    row.append(textNode("p", "No recent heartbeat. Its network session may stay active until the gateway times it out."));
  }
  if (!ended && (!device.requested || device.delivered)) {
    const button = textNode("button","Request network logout");
    button.className = "danger";
    button.onclick = async () => {
      button.disabled = true;
      try {
        if (device.id === state.current) {
          portalLogout();
          await call("signout");
          setToken(null);
          return;
        }
        await call("request", {id:device.id});
        notice("Logout queued for " + device.id.slice(0,8));
      } catch (error) { notice(error.message); }
    };
    row.append(button);
  }
  return row;
}
let missedPulses = 0;
async function pulse() {
  clearTimeout(timer);
  if (!token || pulsing) return;
  pulsing = true;
  try {
    const state = await call("pulse");
    missedPulses = 0;
    el("who").textContent = state.name + " · My devices";
    el("list").replaceChildren(...state.devices.map(device => render(device, state)));
    const me = state.devices.find(d => d.id === state.current);
    if (me.requested && !me.delivered) {
      const ack = await call("ack", {request:me.requested});
      if (ack.accepted) {
        if (!/^https?:\/\//i.test(ack.url)) throw new Error("Server sent an unusable logout URL.");
        store("lanAuth", null);
        location.replace(ack.url);
        return;
      }
    }
  } catch (error) {
    missedPulses += 1;
    if (missedPulses >= MISS_LIMIT && token) {
      portalLogout(undefined, true);
      setToken(null);
      notice("Lost connection to server. Signed out.");
      return;
    }
    notice(error.message + ` (${missedPulses}/${MISS_LIMIT})`);
    el("list").replaceChildren();
  } finally {
    pulsing = false;
  }
  if (token) timer = setTimeout(pulse, PULSE_MS);
}
// Background tabs are throttled or frozen. Heartbeat the moment the page is usable again.
function resume() {
  if (document.visibilityState === "hidden") return;
  syncWakeLock();
  if (token) pulse();
}
async function syncWakeLock() {
  const api = globalThis.navigator?.wakeLock;
  if (!api) return;
  try {
    const wanted = !!token && read("keepAwake") === "1" && document.visibilityState === "visible";
    if (wakeLock && !wanted) {
      await wakeLock.release();
      wakeLock = null;
    } else if (!wakeLock && wanted) {
      wakeLock = await api.request("screen");
      wakeLock.addEventListener("release", () => { wakeLock = null; });
    }
  } catch { /* Denied (low battery, no HTTPS): the toggle is only a convenience. */ }
}
el("login").onsubmit = async event => {
  event.preventDefault();
  el("submit").disabled = true;
  notice("Signing in…");
  try {
    const result = await call("signin", {
      username:el("username").value.trim(), password:el("password").value
    }, SIGNIN_TIMEOUT_MS);
    setToken(result.token);
    pulse();
  } catch (error) { notice(error.message); }
  finally {
    el("password").value = "";
    el("submit").disabled = false;
  }
};
function portalLogout(url = "http://192.168.40.1:1000/logout?logout", allowRedirect = false) {
  if (allowRedirect) {
    location.assign(url);
    return;
  }
  window.open(url, "_blank", "noopener");
  // Blocked as mixed content when the tracker itself is served over HTTPS; the window above still works.
  fetch(url, { mode: "no-cors" }).catch(() => {});
}

el("signout").onclick = async () => {
  try {
    portalLogout();
    await call("signout");
    setToken(null);
  } catch (error) { notice(error.message); }
};
el("awakeRow").hidden = !globalThis.navigator?.wakeLock;
el("awake").checked = read("keepAwake") === "1";
el("awake").onchange = () => {
  store("keepAwake", el("awake").checked ? "1" : null);
  syncWakeLock();
};
window.addEventListener("storage", event => {
  if (event.key === "lanAuth" || event.key === null) location.reload();
});
document.addEventListener("visibilitychange", resume);
window.addEventListener("pageshow", resume);
window.addEventListener("online", resume);
setToken(token);
if (token) pulse();
