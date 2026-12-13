"use strict";
const $ = id => document.getElementById(id);
const role = () => document.querySelector("input[name=role]:checked").value;
const mode = () => document.querySelector("input[name=mode]:checked").value;
const pick = (name, value) => { const x = document.querySelector('input[name=' + name + '][value="' + value + '"]'); if (x) x.checked = true; };
let key = location.hash.slice(1) || sessionStorage.getItem("panelKey") || "";
if (location.hash) {
  sessionStorage.setItem("panelKey", key);
  history.replaceState(null, "", location.pathname);
}
let sample = null, rates = null, polled = 0, progressShown = false;
let current = null, busy = false, closed = false, lastError = "", checking = null, editing = false, starting = false, stopping = false, prompted = false, pickRole = false;
let proxyEditing = false, proxyPrompted = false;
const KIND = {socks5: "SOCKS5", http: "HTTP"};
function message(value, error = false) {
  $("message").textContent = value;
  $("message").hidden = !value;
  $("message").classList.toggle("error", error);
}
async function api(name, data = {}, signal) {
  const res = await fetch("/api/" + name, {method:"POST", cache:"no-store", signal,
    headers:{"Content-Type":"application/json","X-Panel-Key":key}, body:JSON.stringify(data)});
  const obj = await res.json();
  if (!res.ok) throw new Error(obj.error || "The request failed.");
  return obj;
}
// Speed in bits per second, the unit speed tests use.
function speed(bps) {
  return bps < 1e6 ? (bps / 1e3).toFixed(0) + " Kbps" : (bps / 1e6).toFixed(bps < 1e8 ? 1 : 0) + " Mbps";
}
function size(bytes) {
  return bytes < 1e9 ? (bytes / 1e6).toFixed(1) + " MB" : (bytes / 1e9).toFixed(2) + " GB";
}
function measure(state) {
  // The program reports byte totals and when it read them; two readings give the speed.
  if (!state.running || typeof state.down !== "number") { sample = rates = null; return; }
  if (sample && state.clock > sample.clock && state.down >= sample.down && state.up >= sample.up) {
    const seconds = state.clock - sample.clock;
    rates = {down: (state.down - sample.down) * 8 / seconds, up: (state.up - sample.up) * 8 / seconds};
  }
  sample = {down: state.down, up: state.up, clock: state.clock};
}
function render() {
  if (!current || closed) return;
  const running = current.running;
  const connecting = starting || Boolean(current.starting);
  const isMain = role() === "main", isProxy = role() === "proxy", isLocal = role() === "end";
  // Older programs serving this panel know nothing of proxy servers.
  const hasProxy = "proxy_server" in current, server = current.proxy_server;
  const needsProxy = isProxy && hasProxy && !server;
  // A process started before an update may still serve the newer panel files.
  const canEdit = typeof current.main_ip === "string" && Array.isArray(current.direct_ips);
  const mainIp = canEdit ? current.main_ip : current.main.split(":")[0];
  const directIps = canEdit ? current.direct_ips : [];
  // Only Local needs addresses: the Host listens on every interface.
  const needsAddress = canEdit && !mainIp && isLocal;
  const allMode = (running ? current.mode : mode()) === "all";
  $("status").textContent = connecting ? "Connecting..." : running ? "Running" : "Stopped";
  $("status").classList.toggle("on", running && !connecting);
  $("status").classList.toggle("pending", connecting);
  $("roles").disabled = busy || running || connecting;
  $("modes").disabled = busy || running || connecting;
  $("mainFields").hidden = !isMain;
  $("endFields").hidden = isMain;
  $("pairBox").hidden = !running || !isMain;
  $("inputBox").hidden = running || !isLocal;
  $("strictBox").hidden = !allMode || !hasProxy;
  $("strict").disabled = busy || running || connecting;
  $("proxyView").hidden = !isProxy || proxyEditing;
  $("proxyEditor").hidden = !isProxy || !proxyEditing;
  $("proxyAddr").textContent = !hasProxy ? "Restart Open-Proxy.cmd to use a proxy server" : server
    ? KIND[server.kind] + " \u00b7 " + server.host + ":" + server.port + (server.user ? " \u00b7 " + server.user : "") : "Not set";
  $("proxyDirect").textContent = server && server.direct_ips.length ? server.direct_ips.join(", ") : "None";
  $("editProxy").disabled = busy || running || connecting || proxyEditing || !hasProxy;
  $("proxyHint").hidden = !running && !needsProxy;
  $("proxyHint").textContent = needsProxy ? "Enter the proxy server before starting." : "Stop the proxy to change it.";
  $("saveProxy").disabled = busy || running;
  $("cancelProxy").disabled = busy;
  $("pair").placeholder = current.paired ? "Saved pairing code · leave blank to reuse" : "Paste the code from the Host";
  // The address editor belongs to Local; an open editor must not block the Host.
  $("start").disabled = busy || running || connecting || (editing && isLocal) || (proxyEditing && isProxy) || needsAddress || needsProxy || (isProxy && !hasProxy);
  $("editAddresses").disabled = busy || running || connecting || editing || !canEdit;
  $("editHint").hidden = canEdit && !running && !needsAddress;
  $("editHint").textContent = !canEdit ? "Exit program, then restart Open-Proxy.cmd to enable address editing."
    : needsAddress ? "Enter the Host IP before starting." : "Stop the proxy to change addresses.";
  $("addressEditor").hidden = !editing || !isLocal;
  $("addressView").hidden = editing || !isLocal;  // The editor shows the same values.
  $("saveAddresses").disabled = busy || running;
  $("cancelAddresses").disabled = busy;
  $("mainIp").disabled = busy || running;
  $("directIps").disabled = busy || running;
  $("viaAddr").textContent = mainIp || "Not set";
  $("directAddr").textContent = directIps.length ? directIps.join(", ") : "None";
  $("stop").textContent = connecting ? "Cancel start" : "Stop proxy";
  $("stop").disabled = stopping || (connecting ? !current.starting : busy || !running);
  $("check").hidden = !running || isMain;
  $("check").disabled = busy || Boolean(checking);
  $("reveal").disabled = busy;
  $("speed").hidden = !running;
  $("down").textContent = rates ? speed(rates.down) : "\u2013";
  $("up").textContent = rates ? speed(rates.up) : "\u2013";
  $("stats").textContent = (typeof current.down === "number" ? "Total \u2193 " + size(current.down) + " \u2191 " + size(current.up) + " \u00b7 " : "")
    + current.completed + " connections";
  $("mainAddr").textContent = "All network interfaces, port " + (current.port || 8443);
  // In All programs mode every program is already routed, so no special terminal is needed.
  $("terminal").hidden = !running || isMain || allMode;
  $("terminal").disabled = busy;
  if (!running || !isMain) {
    $("secret").value = ""; $("secretBox").hidden = true; $("reveal").textContent = "Show pairing code";
  }
}
async function refresh(first = false) {
  const state = await api("status");
  polled = Date.now();
  current = state;
  measure(state);
  if (state.running || first || pickRole) {
    pick("role", state.role || state.preferred);
    pickRole = false;
  }
  if ((state.running || first) && state.mode) pick("mode", state.mode);
  if ((state.running || first) && typeof state.strict === "boolean") $("strict").checked = state.strict;
  render();
  promptForAddress();
  // A missing sing-box.exe is downloaded during Start: show how far it got.
  if (starting && state.progress) { message(state.progress); progressShown = true; }
  else if (starting && progressShown) { message("Connecting to the Host\u2026 Approve the administrator prompt to route all programs."); progressShown = false; }
  if (state.last && lastError !== state.last) {message(state.last, true); lastError = state.last;}
}
async function act(fn) {
  if (busy || closed) return;
  busy = true; render();
  try {await fn();} catch(e) {message(e.message || "Connection failed.", true);}
  finally {busy = false; if (!closed) {try {await refresh();} catch(e) {message(e.message,true);}}}
}
function promptForAddress() {
  // Local can't start without a Host IP, so open the editor once when it is missing.
  if (!prompted && current && !current.running && current.main_ip === "" && role() === "end") {prompted = true; openEditor();}
  if (!proxyPrompted && current && !current.running && current.proxy_server === null && role() === "proxy") {proxyPrompted = true; openProxyEditor();}
}
function openProxyEditor() {
  const server = current.proxy_server;
  $("proxyKind").value = server ? server.kind : "socks5";
  $("proxyHost").value = server ? server.host : "";
  $("proxyPort").value = server ? String(server.port) : "";
  $("proxyUser").value = server ? server.user : "";
  $("proxyPassword").value = "";  // the saved password never comes back to the panel
  $("proxyPassword").placeholder = server && server.password_saved ? "Saved \u00b7 leave blank to keep" : "Optional";
  $("proxyDirectIps").value = server ? server.direct_ips.join("\n") : "";
  proxyEditing = true; render(); $("proxyHost").focus();
}
document.querySelectorAll("input[name=role]").forEach(x => x.onchange = () => {message(""); render(); promptForAddress();});
document.querySelectorAll("input[name=mode]").forEach(x => x.onchange = () => {message(""); render();});
function openEditor() {
  $("mainIp").value = current.main_ip;
  $("directIps").value = current.direct_ips.join("\n");
  editing = true; render(); $("mainIp").focus();
}
$("editAddresses").onclick = openEditor;
$("editProxy").onclick = openProxyEditor;
$("cancelProxy").onclick = () => { proxyEditing = false; $("proxyPassword").value = ""; render(); };
$("saveProxy").onclick = () => act(async () => {
  const password = $("proxyPassword").value;
  current = await api("proxy", {kind:$("proxyKind").value, host:$("proxyHost").value.trim(), port:$("proxyPort").value.trim(),
    user:$("proxyUser").value.trim(), password, keep_password: password ? "0" : "1", direct_ips:$("proxyDirectIps").value});
  $("proxyPassword").value = ""; proxyEditing = false;
  message("Proxy server saved. Start the proxy to use it.");
});
$("cancelAddresses").onclick = () => { editing = false; render(); };
$("saveAddresses").onclick = () => act(async () => {
  current = await api("addresses", {main_ip:$("mainIp").value.trim(), direct_ips:$("directIps").value});
  editing = false; pickRole = true;
  message("Addresses saved. Start the proxy to use the new settings.");
});
$("start").onclick = () => act(async () => {
  starting = true; progressShown = false; render();
  let result = {};
  try {
  const via = role() === "proxy" ? "the proxy server" : "the Host";
  message(role() === "main" ? "Starting listener…" : mode() === "all"
    ? "Connecting to " + via + "… Approve the administrator prompt to route all programs." : "Connecting to " + via + "…");
  result = await api("start", {role:role(), code:$("pair").value.trim(), mode:mode(), strict:$("strict").checked ? "on" : "off"});
  } finally { starting = false; }
  $("pair").value = ""; lastError = "";
  message((role() === "main" ? "Ready. Share the pairing code with Local." : mode() === "all"
    ? "All programs now use " + (role() === "proxy" ? "the proxy server." : "the Host's connection.")
    : "Windows routing is on. Open a new page in Edge or Chrome.") + (result.note ? " " + result.note : ""));
});
$("stop").onclick = async () => {
  if (stopping || closed) return;
  if (starting || current?.starting) {
    stopping = true; render();
    try { await api("stop"); message("Start cancelled. Proxy stopped."); }
    catch(e) { message(e.message, true); }
    finally { stopping = false; await refresh().catch(e => message(e.message, true)); }
    return;
  }
  await act(async () => {if (checking) checking.abort(); await api("stop"); message("Stopped. Local uses its own connection again.");});
};
$("reveal").onclick = () => act(async () => {
  if (!$("secretBox").hidden) {
    $("secret").value = ""; $("secretBox").hidden = true; $("reveal").textContent = "Show pairing code"; return;
  }
  $("secret").value = (await api("pair")).code; $("secretBox").hidden = false; $("reveal").textContent = "Hide pairing code";
});
$("copy").onclick = async () => {
  try {await navigator.clipboard.writeText($("secret").value); message("Pairing code copied. Send it privately to Local.");}
  catch(e) {$("secret").focus(); $("secret").select(); message("Press Ctrl+C to copy the selected code.");}
};
$("check").onclick = async () => {
  if (checking || busy || closed) return;
  checking = new AbortController(); render();
  message("Checking the public IPv4 address through your proxy…");
  try {
    const check = await api("check", {}, checking.signal);
    if (current.role === "proxy") { message("Exit IP: " + check.ip + " · through the proxy server."); return; }
    const expected = current.main_ip || current.main.split(":")[0], match = check.ip === expected;
    message("Exit IP: " + check.ip + (match ? " · Matches the Host IP." : " · Different from " + expected + ". Check the Host site's upstream NAT."), !match);
  } catch(e) {
    if (e.name !== "AbortError") message(e.message, true);
  } finally { checking = null; render(); }
};
$("terminal").onclick = () => act(async () => { await api("terminal"); message("Routed Command Prompt opened."); });
$("quit").onclick = () => act(async () => {
  if (checking) checking.abort();
  await api("quit"); closed = true; $("status").classList.remove("on"); $("status").textContent = "Closed";
  $("secret").value = ""; $("secretBox").hidden = true; $("pair").value = ""; $("speed").hidden = true;
  document.querySelectorAll("button, input, textarea").forEach(i => i.disabled = true);
  message("Program closed. You can close this window.");
});
refresh(true).catch(e => message(e.message,true));
// Every second while running (for the speed) or starting; every 3 seconds otherwise.
setInterval(() => {
  if (closed || (busy && !starting)) return;
  if (!current?.running && !starting && Date.now() - polled < 2900) return;
  refresh().catch(() => {message("Control panel disconnected. Reopen Paired App Proxy.",true);});
}, 1000);
