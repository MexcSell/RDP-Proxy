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
let current = null, busy = false, closed = false, lastError = "", checking = null, editing = false, starting = false, stopping = false, prompted = false, pickRole = false;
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
function render() {
  if (!current || closed) return;
  const running = current.running;
  const connecting = starting || Boolean(current.starting);
  const isMain = role() === "main";
  // A process started before an update may still serve the newer panel files.
  const canEdit = typeof current.main_ip === "string" && Array.isArray(current.direct_ips);
  const mainIp = canEdit ? current.main_ip : current.main.split(":")[0];
  const directIps = canEdit ? current.direct_ips : [];
  // Only Local needs addresses: the Host listens on every interface.
  const needsAddress = canEdit && !mainIp && !isMain;
  const allMode = (running ? current.mode : mode()) === "all";
  $("status").textContent = connecting ? "Connecting..." : running ? "Running" : "Stopped";
  $("status").classList.toggle("on", running && !connecting);
  $("status").classList.toggle("pending", connecting);
  $("roles").disabled = busy || running || connecting;
  $("modes").disabled = busy || running || connecting;
  $("mainFields").hidden = !isMain;
  $("endFields").hidden = isMain;
  $("pairBox").hidden = !running || !isMain;
  $("inputBox").hidden = running;
  $("pair").placeholder = current.paired ? "Saved pairing code · leave blank to reuse" : "Paste the code from the Host";
  // The address editor belongs to Local; an open editor must not block the Host.
  $("start").disabled = busy || running || connecting || (editing && !isMain) || needsAddress;
  $("editAddresses").disabled = busy || running || connecting || editing || !canEdit;
  $("editHint").hidden = canEdit && !running && !needsAddress;
  $("editHint").textContent = !canEdit ? "Exit program, then restart Open-Proxy.cmd to enable address editing."
    : needsAddress ? "Enter the Host IP before starting." : "Stop the proxy to change addresses.";
  $("addressEditor").hidden = !editing;
  $("addressView").hidden = editing;  // The editor shows the same values.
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
  $("stats").hidden = !running;
  $("stats").textContent = current.completed + " application connections opened this session";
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
  current = state;
  if (state.running || first || pickRole) {
    pick("role", state.role || state.preferred);
    pickRole = false;
  }
  if ((state.running || first) && state.mode) pick("mode", state.mode);
  render();
  promptForAddress();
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
}
document.querySelectorAll("input[name=role]").forEach(x => x.onchange = () => {message(""); render(); promptForAddress();});
document.querySelectorAll("input[name=mode]").forEach(x => x.onchange = () => {message(""); render();});
function openEditor() {
  $("mainIp").value = current.main_ip;
  $("directIps").value = current.direct_ips.join("\n");
  editing = true; render(); $("mainIp").focus();
}
$("editAddresses").onclick = openEditor;
$("cancelAddresses").onclick = () => { editing = false; render(); };
$("saveAddresses").onclick = () => act(async () => {
  current = await api("addresses", {main_ip:$("mainIp").value.trim(), direct_ips:$("directIps").value});
  editing = false; pickRole = true;
  message("Addresses saved. Start the proxy to use the new settings.");
});
$("start").onclick = () => act(async () => {
  starting = true; render();
  try {
  message(role() === "main" ? "Starting listener…" : mode() === "all"
    ? "Connecting to the Host… Approve the administrator prompt to route all programs." : "Connecting to the Host…");
  await api("start", {role:role(), code:$("pair").value.trim(), mode:mode()});
  } finally { starting = false; }
  $("pair").value = ""; lastError = "";
  message(role() === "main" ? "Ready. Share the pairing code with Local." : mode() === "all"
    ? "All programs now use the Host's connection." : "Windows routing is on. Open a new page in Edge or Chrome.");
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
  $("secret").value = ""; $("secretBox").hidden = true; $("pair").value = ""; $("stats").hidden = true;
  document.querySelectorAll("button, input, textarea").forEach(i => i.disabled = true);
  message("Program closed. You can close this tab.");
});
refresh(true).catch(e => message(e.message,true));
setInterval(() => {if ((!busy || starting) && !closed) refresh().catch(() => {message("Control panel disconnected. Reopen Paired App Proxy.",true);});}, 3000);
