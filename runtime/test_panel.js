const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const source = fs.readFileSync(__dirname + '/panel.js', 'utf8');
const html = fs.readFileSync(__dirname + '/panel.html', 'utf8');
const nodes = Object.fromEntries([...html.matchAll(/id="([^"]+)"/g)].map(m => [m[1], {disabled:true, value:'', focus(){}, classList:{toggle(){},remove(){}}}]));
// One checked radio per group: role (main/end) and mode (browser/all).
const radios = {role:{value:'end'}, mode:{value:'browser'}};
const state = {running:true, role:'end', preferred:'end', paired:true, completed:4, main:'198.51.100.7:8443', last:''};
const context = vm.createContext({document:{getElementById:id=>nodes[id],querySelector:q=>{const m=/name=(\w+)\](?:\[value="(\w+)"\])?/.exec(q); if(!m) return null; if(m[2]) return {set checked(v){if(v) radios[m[1]].value=m[2];}}; return radios[m[1]];},querySelectorAll:()=>[]},location:{hash:'#key',pathname:'/'},sessionStorage:{setItem(){},getItem(){}},history:{replaceState(){}},fetch:async()=>({ok:true,json:async()=>state}),setInterval(){}});
(async()=>{
  vm.runInContext(source,context);
  await vm.runInContext('refresh(true)',context);
  assert.equal(nodes.stop.disabled,false);
  assert.equal(nodes.start.disabled,true);
  assert.equal(nodes.editAddresses.disabled,true);
  assert.equal(nodes.viaAddr.textContent,'198.51.100.7');
  state.running=false;
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.start.disabled,false);
  assert.equal(nodes.editAddresses.disabled,true);
  assert.match(nodes.editHint.textContent,/restart/i);
  state.main_ip='192.0.2.1'; state.direct_ips=['192.0.2.2'];
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.editAddresses.disabled,false);
  assert.equal(nodes.viaAddr.textContent,'192.0.2.1');
  state.starting=true;
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.status.textContent,'Connecting...');
  assert.equal(nodes.stop.textContent,'Cancel start');
  assert.equal(nodes.stop.disabled,false);
  assert.equal(nodes.start.disabled,true);
  state.starting=false;
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.start.disabled,false);
  // Without a saved main address, Start stays off and the address editor opens.
  state.main_ip=''; state.main=''; state.direct_ips=[];
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.start.disabled,true);
  assert.equal(nodes.addressEditor.hidden,false);
  assert.match(nodes.editHint.textContent,/Enter the Host IP/);
  assert.equal(nodes.viaAddr.textContent,'Not set');
  assert.equal(nodes.directAddr.textContent,'None');
  // First run on the Host: the panel starts on Local, opens the address editor, and the
  // user then switches to Host. Start must be usable without entering any address.
  assert.equal(nodes.addressEditor.hidden,false);
  radios.role.value='main';
  vm.runInContext('render()',context);
  assert.equal(nodes.start.disabled,false);
  state.role='main'; state.preferred='main';
  await vm.runInContext('pickRole=true; refresh()',context);
  assert.equal(radios.role.value,'main');
  assert.equal(nodes.endFields.hidden,true);
  assert.equal(nodes.start.disabled,false);
  assert.equal(nodes.mainAddr.textContent,'All network interfaces, port 8443');
  // Local in All programs mode: the mode is restored and the routed terminal is hidden.
  Object.assign(state,{role:'end',preferred:'end',running:true,mode:'all',main_ip:'192.0.2.1',main:'192.0.2.1:8443'});
  await vm.runInContext('refresh(true)',context);
  assert.equal(radios.mode.value,'all');
  assert.equal(nodes.terminal.hidden,true);
  assert.equal(nodes.check.hidden,false);
  // Speed: two readings 2 s apart, 5 MB down and 125 kB up -> 20.0 Mbps and 500 Kbps.
  Object.assign(state,{down:1000000, up:175000, clock:100});
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.speed.hidden,false);
  assert.equal(nodes.down.textContent,'\u2013');            // one reading: no speed yet
  Object.assign(state,{down:6000000, up:300000, clock:102});
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.down.textContent,'20.0 Mbps');
  assert.equal(nodes.up.textContent,'500 Kbps');
  assert.match(nodes.stats.textContent,/Total \u2193 6\.0 MB \u2191 0\.3 MB/);
  // Totals reset (the program restarted): the old reading is not used for a speed.
  Object.assign(state,{down:10, up:10, clock:103});
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.down.textContent,'20.0 Mbps');
  state.running=false;
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.speed.hidden,true);
  // While Start downloads sing-box, the panel shows the progress.
  Object.assign(state,{starting:true, progress:'Downloading sing-box: 12.0 of 31.7 MB'});
  await vm.runInContext('starting=true; refresh()',context);
  assert.equal(nodes.message.textContent,'Downloading sing-box: 12.0 of 31.7 MB');
  delete state.progress;
  await vm.runInContext('refresh()',context);
  assert.match(nodes.message.textContent,/administrator prompt/);
  // Proxy server role: Start waits for a saved proxy, and the editor opens once.
  Object.assign(state,{running:false, starting:false, role:'', preferred:'proxy', proxy_server:null, strict:true, mode:'all'});
  delete state.progress;
  radios.role.value='proxy';
  await vm.runInContext('starting=false; refresh()',context);
  assert.equal(nodes.start.disabled,true);
  assert.equal(nodes.proxyEditor.hidden,false);
  assert.equal(nodes.inputBox.hidden,true);          // no pairing code for a proxy server
  assert.equal(nodes.addressView.hidden,true);
  assert.equal(nodes.strictBox.hidden,false);        // All programs: strict routing choice
  vm.runInContext('proxyEditing=false',context);
  state.proxy_server={kind:'socks5', host:'proxy.example.com', port:1080, user:'alice', password_saved:true, direct_ips:['192.0.2.7']};
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.start.disabled,false);
  assert.equal(nodes.proxyAddr.textContent,'SOCKS5 \u00b7 proxy.example.com:1080 \u00b7 alice');
  assert.equal(nodes.proxyDirect.textContent,'192.0.2.7');
  vm.runInContext('openProxyEditor()',context);
  assert.equal(nodes.proxyPassword.value,'');        // the saved password is never filled in
  assert.match(nodes.proxyPassword.placeholder,/leave blank to keep/);
  assert.equal(nodes.start.disabled,true);           // not while the editor is open
  console.log('Panel status compatibility and cancellation controls tests passed.');
})().catch(e=>{console.error(e);process.exitCode=1;});
