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
let sample = null, rates = null, polled = 0;
let current = null, busy = false, closed = false, lastError = "", checking = null, editing = false, starting = false, stopping = false, prompted = false, pickRole = false;
let proxyEditing = false, proxyPrompted = false;
let serverEditing = false, serverPrompted = false, publicIp = "";
let clientEditing = false, clientPrompted = false;
let trafficDirty = false, backendDirty = false;
const trafficKeys = ["tcp", "udp", "egress", "program_mode", "programs", "ip_mode", "ips"];
const KIND = {socks5: "SOCKS5", http: "HTTP", http_auto: "HTTP or SOCKS5"};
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
  const isServer = role() === "server", hostProxy = current.host_proxy;
  // Local Proxy: Local's routes, through another PC's Host Proxy instead of a paired Host.
  const isClient = role() === "client", farProxy = current.local_proxy;
  const needsClient = isClient && "local_proxy" in current && !farProxy;
  // Local's per-app SOCKS5 route sits next to All programs. Proxy server and older
  // programs don't offer it: fall back to a route that needs no administrator rights.
  const appsRoute = (isLocal || isClient) && Boolean(current.packet_system);
  $("appsChoice").hidden = !appsRoute;
  $("appsHint").textContent = isClient ? "No administrator rights. Apps use 127.0.0.1 without a login (see !)"
    : "No administrator rights. Use Show SOCKS5 login to configure each app";
  // Only where the Route choices are shown: Host and Host Proxy leave Local's choice alone.
  if (!appsRoute && (isProxy || isLocal || isClient) && mode() === "apps") pick("mode", current.packet_system ? "browser" : "manual");
  // Older programs serving this panel know nothing of proxy servers.
  const hasProxy = "proxy_server" in current, server = current.proxy_server;
  const needsProxy = isProxy && hasProxy && !server;
  // A process started before an update may still serve the newer panel files.
  const canEdit = typeof current.main_ip === "string" && Array.isArray(current.direct_ips);
  const mainIp = canEdit ? current.main_ip : current.main.split(":")[0];
  const directIps = canEdit ? current.direct_ips : [];
  // Only Local needs addresses: the Host listens on every interface.
  const needsAddress = canEdit && !mainIp && isLocal;
  const automatic = server?.kind === "http_auto";
  const forced = isProxy && current.packet_system && (automatic || server?.kind === "socks5");
  $("systemTitle").textContent = "All programs";
  // Local's second Route uses the same Windows router as Proxy server, towards the Host.
  const system = Boolean(current.packet_system) && (isProxy
    ? Boolean(server) && !proxyEditing && (forced || mode() === "manual")
    : (isLocal || isClient) && mode() === "manual");
  const routed = (isProxy || isLocal || isClient) && current.packet_system;
  $("browserLabel").textContent = isProxy ? "Browsers" : "HTTP";
  $("manualLabel").textContent = routed ? "All programs" : "SOCKS5";
  $("manualHint").textContent = !routed ? "Use Show SOCKS5 login to configure each app"
    : isLocal ? "New public IPv4 connections go through the Host"
    : isClient ? "New public IPv4 connections go through the Host Proxy" : "New public IPv4 connections";
  const stale = isProxy && !current.packet_system && (mode() === "manual" || server?.kind === "socks5");
  const legacy = stale || (!current.packet_system && current.mode === "all");
  $("modes").hidden = !!forced || (isProxy && (proxyEditing || !server)) || (isClient && (clientEditing || !farProxy));
  $("systemRoute").hidden = !system;
  $("systemVia").textContent = isLocal ? "the Host" : isClient ? "the Host Proxy" : "the proxy";
  $("backendBox").hidden = !system || !current.backend_options;
  $("backend").disabled = busy || running || connecting || $("backendBox").hidden;
  $("backendHelp").textContent = $("backend").value === "ethernet"
    ? "Uses the dedicated TAP adapter for traffic Windows sends to it. WinDivert handles other eligible connections. First use installs the adapter if needed. Stop and Exit keep it installed."
    : "WinDivert handles eligible connections without a virtual adapter.";
  $("transportBox").hidden = !system;
  const httpOnly = isProxy && (automatic || server?.kind === "http");
  const tcp = $("tcp").value, udp = $("udp").value;
  const protocol = tcp === "proxy" && udp === "proxy" ? "both"
    : tcp === "proxy" && udp === "block" ? "tcp"
    : tcp === "block" && udp === "proxy" ? "udp" : "custom";
  $("transport").value = httpOnly ? "tcp" : protocol;
  $("transport").disabled = busy || running || connecting || httpOnly;
  $("transportHelp").textContent = automatic
    ? "TCP only. Tries HTTP CONNECT first, then SOCKS5 if setup stalls."
    : httpOnly
    ? "Your saved HTTP server supports TCP only. Edit proxy and select a SOCKS5 server to enable UDP."
    : protocol === "udp" ? "Blocks application TCP, including HTTPS and Check exit IP. DNS and SOCKS5 control still use TCP."
    : protocol === "tcp" ? "Blocks application UDP. DNS still works through the proxy."
    : isLocal ? "UDP goes to the Host over UDP port " + (current.port || 8443) + " when it is open, otherwise inside the TCP tunnel."
    : isClient ? "UDP goes to the Host Proxy over UDP port " + (farProxy ? farProxy.port : "") + " when it is open, otherwise inside its TCP connection."
    : "UDP requires support from the SOCKS5 server.";
  $("status").textContent = connecting ? "Connecting..." : running ? "Running" : "Stopped";
  $("status").classList.toggle("on", running && !connecting);
  $("status").classList.toggle("pending", connecting);
  $("roles").disabled = busy || running || connecting;
  $("modes").disabled = busy || running || connecting;
  $("mainFields").hidden = !isMain;
  $("endFields").hidden = isMain || isServer;
  // Host Proxy: this PC is a SOCKS5 and HTTP proxy for other computers.
  $("serverFields").hidden = !isServer;
  $("serverView").hidden = serverEditing;
  $("serverEditor").hidden = !serverEditing;
  $("serverAddr").textContent = hostProxy ? "All network interfaces, port " + hostProxy.port : "Not set";
  $("serverUser").textContent = hostProxy ? hostProxy.user : "Not set";
  $("editServer").disabled = busy || running || connecting || serverEditing || !("host_proxy" in current);
  $("showServer").hidden = !hostProxy;
  $("showServer").disabled = busy;
  $("serverHint").hidden = !running;
  $("saveServer").disabled = busy || running;
  $("cancelServer").disabled = busy;
  if (!isServer || !hostProxy) hideServerShare();
  $("clientView").hidden = !isClient || clientEditing;
  $("clientEditor").hidden = !isClient || !clientEditing;
  $("clientAddr").textContent = !("local_proxy" in current) ? "Restart the program to use Local Proxy"
    : farProxy ? farProxy.host + ":" + farProxy.port + " \u00b7 " + farProxy.user : "Not set";
  $("clientDirect").textContent = farProxy && farProxy.direct_ips.length ? farProxy.direct_ips.join(", ") : "None";
  $("clientSocksPort").textContent = (current.local || "127.0.0.1:1080").split(":")[1];
  $("editClient").disabled = busy || running || connecting || clientEditing || !("local_proxy" in current);
  $("clientHint").hidden = !running;
  $("saveClient").disabled = busy || running;
  $("cancelClient").disabled = busy;
  $("trafficBox").hidden = !current.traffic;
  $("downloads").hidden = !running || isMain || isServer || !current.traffic;
  $("addJob").disabled = busy || !running;
  if ($("downloads").hidden) $("downloads").open = false;
  $("trafficFields").disabled = busy || running || connecting;
  // Local Proxy's listeners need no login for this Windows user.
  $("showSocks").hidden = !running || isMain || isServer || isClient;
  if (!running || isMain || isServer || isClient) hideLogin();
  $("pairBox").hidden = !running || !isMain;
  $("inputBox").hidden = running || !isLocal;
  $("legacyRoute").hidden = !legacy;
  $("proxyView").hidden = !isProxy || proxyEditing;
  $("proxyEditor").hidden = !isProxy || !proxyEditing;
  $("proxyAddr").textContent = !hasProxy ? "Restart Open-Proxy.cmd to use a proxy server" : server
    ? KIND[server.kind] + " \u00b7 " + server.host + ":" + server.port + (server.user ? " \u00b7 " + server.user : "") : "Not set";
  $("proxyDirect").textContent = server && server.direct_ips.length ? server.direct_ips.join(", ") : "None";
  const health = current.upstream_health || [];
  $("upstreamHealth").hidden = !health.length;
  $("upstreamHealth").textContent = health.map(item =>
    item.ip + " · " + (item.cooldown ? "retry pending" : item.latency_ms + " ms") +
    (item.mbps ? " · " + item.mbps + " Mbps" : "")).join(" / ");
  $("editProxy").disabled = busy || running || connecting || proxyEditing || !hasProxy;
  $("proxyHint").hidden = !running && !needsProxy;
  $("proxyHint").textContent = needsProxy ? "Enter the proxy server before starting." : "Stop the proxy to change the server or routing method.";
  $("saveProxy").disabled = busy || running;
  $("cancelProxy").disabled = busy;
  $("pair").placeholder = current.paired ? "Saved pairing code · leave blank to reuse" : "Paste the code from the Host";
  // The address editor belongs to Local; an open editor must not block the Host.
  const reason = stale || (isProxy && !hasProxy) || (legacy && !isMain && mode() === "manual")
    ? "An older copy is running. Choose Exit program in the tray, then run the updated Open-Proxy.cmd as administrator."
    : isServer && !("host_proxy" in current) ? "An older copy is running. Exit the program and reopen it to use Host Proxy."
    : isClient && !("local_proxy" in current) ? "An older copy is running. Exit the program and reopen it to use Local Proxy."
    : isClient && clientEditing ? "Save the Host Proxy or cancel editing to start."
    : needsClient ? "Enter and save the Host Proxy first."
    : isServer && serverEditing ? "Save the port and login or cancel editing to start."
    : isServer && !hostProxy ? "Set the port and login first."
    : isProxy && proxyEditing ? "Save the proxy settings or cancel editing to start."
    : needsProxy ? "Enter and save a proxy server first."
    : isLocal && editing ? "Save the addresses or cancel editing to start."
    : needsAddress ? "Enter a Host IP before starting."
    // Local Proxy's All programs applies the IP filter in the capture rule; nothing can filter by program.
    : system && current.traffic && isClient && $("program_mode").value !== "all"
      ? "All programs can't filter by program. Set Program filter to All, or choose HTTP or SOCKS5 \u00b7 per app."
    : system && current.traffic && isClient && $("ip_mode").value !== "all" && !$("backendBox").hidden && $("backend").value === "ethernet"
      ? "The IP filter works with Packet routing. Choose Packet routing, or set IP filter to All."
    : system && current.traffic && !isClient && ($("program_mode").value !== "all" || $("ip_mode").value !== "all")
      ? "Open TCP, UDP and traffic filters and select All for both filters."
    : system && httpOnly && tcp === "block" ? "The HTTP server needs TCP. Set TCP to Proxy in the traffic settings."
    : system && current.traffic && protocol === "custom" ? "Set TCP and UDP to Proxy or Block, with at least one set to Proxy."
    : trafficDirty && !isMain && !isServer && !system ? "Save the traffic settings before starting." : "";
  $("startReason").hidden = !reason || running || connecting;
  $("startReason").textContent = reason;
  $("start").disabled = busy || running || connecting || Boolean(reason);
  $("start").textContent = trafficDirty && system ? "Save and start proxy" : "Start proxy";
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
  $("check").hidden = !running || isMain || (system && tcp === "block");
  $("check").disabled = busy || Boolean(checking);
  $("reveal").disabled = busy;
  $("speed").hidden = !running;
  $("down").textContent = rates ? speed(rates.down) : "\u2013";
  $("up").textContent = rates ? speed(rates.up) : "\u2013";
  $("stats").textContent = (typeof current.down === "number" ? "Total \u2193 " + size(current.down) + " \u2191 " + size(current.up) + " \u00b7 " : "")
    + current.completed + " connections";
  $("mainAddr").textContent = "All network interfaces, port " + (current.port || 8443);
  // In All programs mode every program is already routed, so no special terminal is needed.
  $("terminal").hidden = !running || isMain || isServer || legacy || system;
  $("terminal").disabled = busy;
  if (!running || !isMain) {
    $("secret").value = ""; $("secretBox").hidden = true; $("reveal").textContent = "Show pairing code";
  }
}
async function refresh(first = false) {
  const state = await api("status");
  polled = Date.now();
  current = state;
  if (state.traffic && !trafficDirty) {
    for (const name of trafficKeys) $(name).value = state.traffic[name];
  }
  // While stopped, keep an unsubmitted choice across status polls and server edits.
  if (state.backend_options && !starting && !state.starting) {
    if (state.running && ["proxy", "end", "client"].includes(state.role) && state.mode === "all") backendDirty = false;
    if (!backendDirty) $("backend").value = state.backend === "ethernet" ? "ethernet" : "packet";
  }
  measure(state);
  if (state.running || first || pickRole) {
    pick("role", state.role || state.preferred);
    pickRole = false;
  }
  if ((state.running || first) && state.mode) pick("mode", state.mode === "all" ? "manual" : state.mode);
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
  if (!proxyPrompted && current && !current.running && current.proxy_server === null && role() === "proxy") {proxyPrompted = true; openProxyEditor();}
  if (!serverPrompted && current && !current.running && current.host_proxy === null && role() === "server") {serverPrompted = true; openServerEditor();}
  if (!clientPrompted && current && !current.running && current.local_proxy === null && role() === "client") {clientPrompted = true; openClientEditor();}
}
let readingJobs = false;
let jobState = "";
async function updateJobs() {
  if (readingJobs || closed || !$("downloads").open || $("downloads").hidden) return;
  readingJobs = true;
  try {
    const jobs = await api("downloads", {action:"list"});
    const signature = JSON.stringify(jobs);
    if (signature === jobState) return;
    jobState = signature;
    $("jobsNotice").textContent = jobs.length ? "Files use their job ID with the .download extension." : "No downloads yet.";
    $("jobs").replaceChildren();
    for (const job of jobs) {
      const row = document.createElement("div");
      row.className = "job";
      const heading = document.createElement("strong");
      heading.textContent = job.id.slice(0,8) + " · " + job.status.toLowerCase() + " · " + job.priority;
      heading.title = job.id;
      row.append(heading);
      const info = job.progress;
      if (info) {
        const summary = document.createElement("p");
        const mib = n => (n / 1048576).toFixed(1) + " MiB";
        summary.textContent = mib(info.received) + " received · " + mib(info.reused) + " reused" +
          (info.total ? " · " + mib(info.total) + " file" : "") + " · " + info.retries + " retries";
        row.append(summary);
      }
      if (job.digest) {
        const code = document.createElement("code");
        code.textContent = job.digest;
        row.append(code);
      }
      const actions = {QUEUED:["Pause","Cancel"],DOWNLOADING:["Pause","Cancel"],PAUSED:["Resume","Cancel"],FAILED:["Retry","Cancel"]};
      for (const label of actions[job.status] || []) {
        const button = document.createElement("button");
        button.className = "secondary";
        button.textContent = label;
        button.onclick = () => act(async () => {
          await api("downloads", {action:label.toLowerCase(), id:job.id});
          await updateJobs();
        });
        row.append(button);
      }
      $("jobs").append(row);
    }
  } catch (error) {
    jobState = "";
    $("jobsNotice").textContent = error.message;
    $("downloads").open = false;
    message(error.message, true);
  } finally {
    readingJobs = false;
  }
}
$("downloads").ontoggle = updateJobs;
$("openFiles").onclick = () => act(() => api("downloads", {action:"folder"}));
$("addJob").onclick = () => act(async () => {
  const job = await api("downloads", {action:"start", url:$("fileUrl").value.trim(),
    sha256:$("fileHash").value.trim(), priority:$("filePriority").value, limit:$("fileLimit").value});
  $("fileUrl").value = $("fileHash").value = "";
  message((job.duplicate ? "Already queued · " : "Download queued · ") + job.id.slice(0,8));
  await updateJobs();
});
function hideLogin() {
  $("socksPassword").value = "";
  $("socksLogin").hidden = true;
  $("showSocks").textContent = "Show SOCKS5 login";
}
$("showSocks").onclick = () => act(async () => {
  if (!$("socksLogin").hidden) return hideLogin();
  $("socksPassword").value = (await api("socks")).password;
  $("socksLogin").hidden = false;
  $("showSocks").textContent = "Hide SOCKS5 login";
});
$("trafficBox").ontoggle = () => { if (!$("trafficBox").open) hideLogin(); };
$("backend").onchange = () => {backendDirty = true; message(""); render();};
$("transport").onchange = () => {
  const value = $("transport").value;
  $("tcp").value = value === "udp" ? "block" : "proxy";
  $("udp").value = value === "tcp" ? "block" : "proxy";
  editedTraffic();
};
function editedTraffic() {
  trafficDirty = trafficKeys.some(name => $(name).value !== current.traffic[name]);
  message(trafficDirty ? "Traffic settings have unsaved changes." : "");
  render();
}
for (const name of trafficKeys) $(name).oninput = editedTraffic;
$("saveTraffic").onclick = () => act(async () => {
  const data = Object.fromEntries(trafficKeys.map(name => [name, $(name).value]));
  current = await api("traffic", data);
  trafficDirty = false;
  message("Traffic settings saved.");
});
$("pickPrograms").onclick = () => act(async () => {
  const {programs} = await api("programs");
  const selected = $("programs").value.split(/\r?\n/).map(s => s.trim()).filter(Boolean);
  const paths = new Map(selected.map(s => [s.toLowerCase(), s]));
  for (const path of programs) paths.set(path.toLowerCase(), path);
  const checked = new Set(selected.map(s => s.toLowerCase()));
  $("programList").replaceChildren();
  for (const [key, path] of paths) {
    const row = document.createElement("label");
    const box = document.createElement("input");
    box.type = "checkbox";
    box.value = path;
    box.checked = checked.has(key);
    const detail = document.createElement("small");
    detail.textContent = path;
    row.append(box, path.split("\\").pop(), detail);
    $("programList").append(row);
  }
  if (!paths.size) $("programList").textContent = "No accessible programs found.";
  $("programSearch").value = "";
  $("programPicker").showModal();
  $("programSearch").focus();
});
$("programSearch").oninput = () => {
  const query = $("programSearch").value.trim().toLowerCase();
  for (const row of $("programList").children) row.hidden = !row.textContent.toLowerCase().includes(query);
};
$("cancelPrograms").onclick = () => $("programPicker").close();
$("usePrograms").onclick = () => {
  const paths = Array.from($("programList").querySelectorAll("input:checked"), box => box.value);
  $("programs").value = paths.join("\n");
  if (!paths.length) $("program_mode").value = "all";
  else if ($("program_mode").value === "all") $("program_mode").value = "only";
  $("programPicker").close();
  editedTraffic();
};
$("proxyKind").onchange = () => { $("protocolHelp").hidden = $("proxyKind").value !== "http_auto"; };
function openProxyEditor() {
  const server = current.proxy_server;
  $("proxyKind").value = server ? server.kind : "socks5";
  $("proxyKind").onchange();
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
  message("Proxy saved. Start the proxy to use it.");
});
// Random logins: unambiguous letters and digits, without modulo bias.
function randomText(length, alphabet = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") {
  let text = "";
  const limit = 256 - 256 % alphabet.length;
  while (text.length < length) {
    for (const byte of crypto.getRandomValues(new Uint8Array(length * 2))) {
      if (byte < limit && text.length < length) text += alphabet[byte % alphabet.length];
    }
  }
  return text;
}
function randomPort() {
  // 20000 to 49151: below Windows' dynamic ports, where Hyper-V and WSL often reserve blocks.
  return String(20000 + crypto.getRandomValues(new Uint32Array(1))[0] % 29152);
}
function generateLogin() {
  $("serverUserInput").value = "u" + randomText(7, "abcdefghijkmnpqrstuvwxyz23456789");
  $("serverPassword").value = randomText(20);
}
function openServerEditor() {
  const saved = current.host_proxy;
  $("serverPort").value = saved ? String(saved.port) : randomPort();
  if (saved) {
    $("serverUserInput").value = saved.user;
    $("serverPassword").value = "";
    $("serverPassword").placeholder = "Saved \u00b7 leave blank to keep";
  } else {
    generateLogin();
    $("serverPassword").placeholder = "At least 8 characters";
  }
  serverEditing = true; hideServerShare(); render(); $("serverPort").focus();
}
function hideServerShare() {
  $("serverText").value = "";
  $("serverShare").hidden = true;
  $("showServer").textContent = "Show login to share";
}
async function showServerShare() {
  const login = await api("host_login");
  $("serverText").value = "Address: " + (publicIp || "this PC's public IPv4 address (Check exit IP shows it)") +
    "\nPort: " + login.port + "\nUser name: " + login.user + "\nPassword: " + login.password +
    "\nProtocol: SOCKS5 or HTTP, or this program's Local Proxy (paste this text under Edit Host Proxy)";
  $("serverShare").hidden = false;
  $("showServer").textContent = "Hide login";
}
$("editServer").onclick = openServerEditor;
function openClientEditor() {
  const saved = current.local_proxy;
  $("clientPaste").value = "";
  $("clientHost").value = saved ? saved.host : "";
  $("clientPort").value = saved ? String(saved.port) : "";
  $("clientUser").value = saved ? saved.user : "";
  $("clientPassword").value = "";  // the saved password never comes back to the panel
  $("clientPassword").placeholder = saved ? "Saved \u00b7 leave blank to keep" : "";
  $("clientDirectIps").value = saved ? saved.direct_ips.join("\n") : "";
  clientEditing = true; render(); $("clientPaste").focus();
}
// The Host Proxy's "Show login to share" text fills in all four fields at once.
function fillFromShared(text) {
  const field = name => (text.match(new RegExp("^\\s*" + name + "\\s*:[ \\t]*(\\S+)[ \\t]*$", "im")) || [])[1];
  const found = {clientHost: field("Address"), clientPort: field("Port"), clientUser: field("User name"), clientPassword: field("Password")};
  let filled = 0;
  for (const [id, value] of Object.entries(found)) if (value) { $(id).value = value; filled++; }
  return filled;
}
$("clientPaste").oninput = () => {
  if (!fillFromShared($("clientPaste").value)) return;
  $("clientPaste").value = "";
  message($("clientHost").value ? "Filled in from the shared login. Check it, then save."
    : "Filled in from the shared login. Enter the far PC's public IP, which Check exit IP shows there.");
};
$("editClient").onclick = openClientEditor;
$("cancelClient").onclick = () => { clientEditing = false; $("clientPassword").value = ""; render(); };
$("saveClient").onclick = () => act(async () => {
  const password = $("clientPassword").value;
  current = await api("local_proxy", {host:$("clientHost").value.trim(), port:$("clientPort").value.trim(),
    user:$("clientUser").value.trim(), password, keep_password: password ? "0" : "1", direct_ips:$("clientDirectIps").value});
  $("clientPassword").value = ""; clientEditing = false;
  message("Host Proxy saved. Start the proxy to use it.");
});
$("clientInfo").onclick = () => {
  const open = $("clientHelp").hidden;
  $("clientHelp").hidden = !open;
  $("clientInfo").setAttribute("aria-expanded", String(open));
};
$("generateLogin").onclick = () => { generateLogin(); message("New login generated. Save it to use it."); };
$("randomPort").onclick = () => { $("serverPort").value = randomPort(); };
$("cancelServer").onclick = () => { serverEditing = false; $("serverPassword").value = ""; render(); };
$("saveServer").onclick = () => act(async () => {
  const password = $("serverPassword").value;
  current = await api("host_proxy", {port:$("serverPort").value.trim(), user:$("serverUserInput").value.trim(),
    password, keep_password: password ? "0" : "1"});
  $("serverPassword").value = ""; serverEditing = false;
  message("Port and login saved. Start the proxy to accept connections.");
});
$("showServer").onclick = () => act(async () => {
  if (!$("serverShare").hidden) return hideServerShare();
  await showServerShare();
});
$("copyServer").onclick = async () => {
  try {await navigator.clipboard.writeText($("serverText").value); message("Login copied. Send it privately.");}
  catch(e) {$("serverText").focus(); $("serverText").select(); message("Press Ctrl+C to copy the selected text.");}
};
$("cancelAddresses").onclick = () => { editing = false; render(); };
$("saveAddresses").onclick = () => act(async () => {
  current = await api("addresses", {main_ip:$("mainIp").value.trim(), direct_ips:$("directIps").value});
  editing = false; pickRole = true;
  message("Addresses saved. Start the proxy to use the new settings.");
});
$("start").onclick = () => act(async () => {
  starting = true; render();
  let result = {};
  try {
  if (trafficDirty && role() !== "main" && !$("transportBox").hidden) {
    const data = Object.fromEntries(trafficKeys.map(name => [name, $(name).value]));
    current = await api("traffic", data);
    trafficDirty = false;
  }
  const via = role() === "proxy" ? "the proxy server" : role() === "client" ? "the Host Proxy" : "the Host";
  message(role() === "main" || role() === "server" ? "Starting listener…" : "Connecting to " + via + "…");
  const request = {role:role(), code:$("pair").value.trim(), mode:mode()};
  if (!$("backendBox").hidden) {
    request.mode = "manual";
    request.backend = $("backend").value;
  }
  result = await api("start", request);
  } finally { starting = false; }
  $("pair").value = ""; lastError = "";
  message((role() === "main" ? "Ready. Share the pairing code with Local." : role() === "server"
    ? "Host Proxy is running on port " + (current.host_proxy ? current.host_proxy.port : "") + ". Share your public IP, the port and the login privately." : result.mode === "all" ? "Routing new eligible public IPv4 connections through " + (role() === "end" ? "the Host." : role() === "client" ? "the Host Proxy." : "the proxy.") : mode() === "manual" || mode() === "apps"
    ? "SOCKS5 proxy is running."
    : "Windows routing is on. Open a new page in a browser that uses the Windows proxy.") + (result.note ? " " + result.note : ""));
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
  await act(async () => {if (checking) checking.abort(); await api("stop");
    message(current?.role === "server" ? "Stopped. The Host Proxy no longer accepts connections." : "Stopped. Local uses its own connection again.");});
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
  message(current.role === "server" ? "Checking this PC's public IPv4 address…" : "Checking the public IPv4 address through your proxy…");
  try {
    const check = await api("check", {}, checking.signal);
    if (current.role === "server") {
      publicIp = check.ip;
      message("This PC's public IP: " + check.ip + ". Others connect to " + check.ip + ":" + current.host_proxy.port +
        " with your login. Behind a router, forward that port to this PC for TCP and UDP.");
      if (!$("serverShare").hidden) await showServerShare();
      return;
    }
    if (current.role === "client") {
      message("Exit IP: " + check.ip + (check.matches_server === false
        ? " · The far PC reaches the Internet from another address than the one you connect to. That is normal behind some routers."
        : " · The far PC's address: traffic goes through the Host Proxy."));
      return;
    }
    if (current.role === "proxy") {
      const mismatch = check.matches_server === false;
      message("Exit IP: " + check.ip + (mismatch
        ? " · Different from the configured server. Check the provider’s exit address."
        : " · Verified through the proxy server."), mismatch);
      return;
    }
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
  document.querySelectorAll("button, input, textarea, select").forEach(i => i.disabled = true);
  message("Program closed. You can close this window.");
});
refresh(true).catch(e => message(e.message,true));
// Every second while running (for the speed) or starting; every 3 seconds otherwise.
setInterval(() => {
  if (closed || (busy && !starting)) return;
  if (!current?.running && !starting && Date.now() - polled < 2900) return;
  if (!busy) updateJobs();
  refresh().catch(() => {message("Control panel disconnected. Reopen Paired App Proxy.",true);});
}, 1000);


