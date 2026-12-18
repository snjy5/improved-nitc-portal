"use strict";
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
function setToken(value) {
  clearTimeout(timer);
  token = value;
  store("lanAuth", value);
  el("login").hidden = !!value;
  el("dashboard").hidden = !value;
  el("list").replaceChildren();
  el("who").textContent = "My devices";
  notice("");
}
async function call(path, body = {}) {
  const active = token;
  const headers = {"Content-Type":"application/json"};
  if (token) headers.Authorization = "Bearer " + token;
  const response = await fetch("/api/" + path, {
    method:"POST", headers, body:JSON.stringify(body), signal:AbortSignal.timeout(3000)
  });
  const result = await response.json();
  if (active !== token) throw new Error("Session changed.");
  if (response.status === 401) setToken(null);
  if (!response.ok) throw new Error(result.error || "Tracker unavailable.");
  return result;
}
function textNode(tag, text) {
  const node = document.createElement(tag);
  node.textContent = text;
  return node;
}
function describe(agent) {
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
  else if (device.requested && !ended) row.append(textNode("p","Logout queued"));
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
  if (!token) return;
  try {
    const state = await call("pulse");
    missedPulses = 0;
    el("who").textContent = state.name + " · My devices";
    el("list").replaceChildren(...state.devices.map(device => render(device, state)));
    const me = state.devices.find(d => d.id === state.current);
    if (me.requested && !me.delivered) {
      const ack = await call("ack", {request:me.requested});
      if (ack.accepted) {
        localStorage.removeItem("lanAuth");
        location.replace(ack.url);
        return;
      }
    }
  } catch (error) {
    missedPulses += 1;
    if (missedPulses >= 2 && token) {
      portalLogout(undefined, true);
      setToken(null);
      notice("Lost connection to server. Signed out.");
      return;
    }
    notice(error.message + ` (${missedPulses}/2)`);
    el("list").replaceChildren();
  }
  if (token) timer = setTimeout(pulse, 5000);
}
el("login").onsubmit = async event => {
  event.preventDefault();
  el("submit").disabled = true;
  notice("");
  try {
    const result = await call("signin", {
      username:el("username").value.trim(), password:el("password").value
    });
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
  fetch(url, { mode: "no-cors" }).catch(() => {});
}

el("signout").onclick = async () => {
  try {
    portalLogout();
    await call("signout");
    setToken(null);
  } catch (error) { notice(error.message); }
};
window.addEventListener("storage", event => {
  if (event.key === "lanAuth" || event.key === null) location.reload();
});
setToken(token);
if (token) pulse();
