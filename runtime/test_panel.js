const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const source = fs.readFileSync(__dirname + '/panel.js', 'utf8');
const html = fs.readFileSync(__dirname + '/panel.html', 'utf8');
const nodes = Object.fromEntries([...html.matchAll(/id="([^"]+)"/g)].map(m => [m[1], {disabled:true, value:'', focus(){}, classList:{toggle(){},remove(){}}}]));
// One checked radio per group: role (main/end) and mode (browser/all).
const radios = {role:{value:'end'}, mode:{value:'browser'}};
const state = {running:true, role:'end', preferred:'end', paired:true, completed:4, main:'198.51.100.7:8443', last:''};
const context = vm.createContext({document:{getElementById:id=>nodes[id],querySelector:q=>{const m=/name=(\w+)\](?:\[value="(\w+)"\])?/.exec(q); if(!m) return null; if(m[2]) return {set checked(v){if(v) radios[m[1]].value=m[2];}}; return radios[m[1]];},querySelectorAll:()=>[]},location:{hash:'#key',pathname:'/'},sessionStorage:{setItem(){},getItem(){}},history:{replaceState(){}},fetch:async()=>({ok:true,json:async()=>state}),setInterval(){},crypto:require('node:crypto').webcrypto});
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
  // An older instance may still report an active virtual adapter. Never offer it for Start.
  assert.doesNotMatch(html, /name="mode" value="all"/);
  assert.match(html, /name="mode" value="manual"/);
  Object.assign(state,{role:'end',preferred:'end',running:true,mode:'all',main_ip:'192.0.2.1',main:'192.0.2.1:8443'});
  await vm.runInContext('refresh(true)',context);
  assert.equal(radios.mode.value,'manual');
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
  assert.equal(nodes.legacyRoute.hidden,false);
  assert.equal(nodes.start.disabled,true);
  // Local with the packet router: the second Route is All programs through the Host, with
  // the routing and traffic choices. A saved HTTP proxy server must not limit it to TCP.
  Object.assign(state,{running:false, starting:false, role:'end', preferred:'end', packet_system:true,
    backend_options:true, main_ip:'192.0.2.1', main:'192.0.2.1:8443', direct_ips:[], port:8443, mode:'manual',
    proxy_server:{kind:'http', host:'proxy.example.com', port:3128, user:'', password_saved:false, direct_ips:[]}});
  radios.role.value='end'; radios.mode.value='manual';
  await vm.runInContext('editing=false; refresh()',context);
  assert.equal(nodes.manualLabel.textContent,'All programs');
  assert.match(nodes.manualHint.textContent,/through the Host/);
  assert.equal(nodes.systemRoute.hidden,false);
  assert.equal(nodes.systemVia.textContent,'the Host');
  assert.equal(nodes.backendBox.hidden,false);
  assert.equal(nodes.transportBox.hidden,false);
  assert.equal(nodes.transport.disabled,false);
  assert.match(nodes.transportHelp.textContent,/UDP port 8443/);
  assert.equal(nodes.terminal.hidden,true);
  radios.mode.value='browser';
  vm.runInContext('render()',context);
  assert.equal(nodes.systemRoute.hidden,true);
  assert.equal(nodes.transportBox.hidden,true);
  // Per-app SOCKS5 sits next to All programs on Local and needs no administrator rights.
  assert.equal(nodes.appsChoice.hidden,false);
  radios.mode.value='apps';
  vm.runInContext('render()',context);
  assert.equal(radios.mode.value,'apps');
  assert.equal(nodes.systemRoute.hidden,true);
  assert.equal(nodes.backendBox.hidden,true);
  assert.equal(nodes.transportBox.hidden,true);
  assert.equal(nodes.start.disabled,false);
  // Looking at Host or Host Proxy, where no Route is shown, keeps Local's choice.
  for (const other of ['main','server']) {
    radios.role.value=other;
    vm.runInContext('render()',context);
    assert.equal(radios.mode.value,'apps');
  }
  radios.role.value='end';
  // Proxy server doesn't offer it: the choice hides and falls back to Browsers.
  radios.role.value='proxy';
  vm.runInContext('render()',context);
  assert.equal(nodes.appsChoice.hidden,true);
  assert.equal(radios.mode.value,'browser');
  // An older program without the router: Local's SOCKS5 is per app already.
  radios.role.value='end'; radios.mode.value='apps'; state.packet_system=false;
  vm.runInContext('render()',context);
  assert.equal(nodes.appsChoice.hidden,true);
  assert.equal(radios.mode.value,'manual');
  state.packet_system=true;
  Object.assign(state,{main_ip:'', main:'', direct_ips:[]});
  delete state.backend_options; delete state.port;
  radios.mode.value='manual';
  // Proxy server role: Start waits for a saved proxy, and the editor opens once.
  Object.assign(state,{running:false, starting:false, role:'', preferred:'proxy', packet_system:true, proxy_server:null, mode:'manual'});
  delete state.progress;
  radios.role.value='proxy';
  await vm.runInContext('starting=false; refresh()',context);
  assert.equal(nodes.start.disabled,true);
  assert.equal(nodes.proxyEditor.hidden,false);
  assert.equal(nodes.inputBox.hidden,true);          // no pairing code for a proxy server
  assert.equal(nodes.addressView.hidden,true);
  assert.equal(nodes.legacyRoute.hidden,true);
  vm.runInContext('proxyEditing=false',context);
  state.proxy_server={kind:'socks5', host:'proxy.example.com', port:1080, user:'alice', password_saved:true, direct_ips:['192.0.2.7']};
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.start.disabled,false);
  assert.equal(nodes.proxyAddr.textContent,'SOCKS5 \u00b7 proxy.example.com:1080 \u00b7 alice');
  assert.equal(nodes.proxyDirect.textContent,'192.0.2.7');
  assert.equal(nodes.systemRoute.hidden,false);
  assert.equal(nodes.modes.hidden,true);
  assert.match(html, /id="browserLabel">HTTP</);
  assert.match(html, /id="manualLabel">SOCKS5</);
  assert.match(html, /value="http_auto">HTTP or SOCKS5</);
  assert.match(html, /value="packet">Packet routing \(WinDivert\)</);
  assert.match(html, /value="ethernet">Virtual Ethernet \(persistent\)</);
  assert.equal(nodes.backendBox.hidden,true); // Older servers keep packet routing.
  state.proxy_server.kind='http';
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.modes.hidden,false);
  assert.equal(nodes.systemRoute.hidden,false);
  state.proxy_server.kind='http_auto';
  radios.mode.value='browser';
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.systemRoute.hidden,false);
  assert.equal(nodes.modes.hidden,true);
  assert.equal(nodes.transport.value,'tcp');
  assert.match(nodes.proxyAddr.textContent,/HTTP or SOCKS5/);
  assert.match(nodes.transportHelp.textContent,/HTTP CONNECT/);
  assert.equal(nodes.start.disabled,false);
  // Routing and proxy type are independent. Changing the backend should
  // survive a status refresh before Start and always switch with Stop.
  const requests=[];
  const originalFetch=context.fetch;
  context.fetch=async (url,options)=>{
    if (url==='/api/start') requests.push(JSON.parse(options.body));
    return {ok:true,json:async()=>state};
  };
  state.backend_options=true;
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.backendBox.hidden,false);
  assert.equal(nodes.backend.value,'packet');
  assert.equal(nodes.backend.disabled,false);
  nodes.backend.value='ethernet';
  nodes.backend.onchange();
  state.backend='packet';
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.backend.value,'ethernet');
  assert.match(nodes.backendHelp.textContent,/keep it installed/);
  await nodes.start.onclick();
  assert.equal(requests.at(-1).mode,'manual');
  assert.equal(requests.at(-1).backend,'ethernet');
  Object.assign(state,{running:true,role:'proxy',mode:'all',backend:'ethernet'});
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.backend.value,'ethernet');
  assert.equal(nodes.backend.disabled,true);
  assert.equal(nodes.transport.disabled,true);
  Object.assign(state,{running:false,mode:'manual'});
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.backend.disabled,false);
  nodes.editProxy.onclick();
  assert.equal(nodes.proxyKind.value,'http_auto');
  assert.equal(nodes.protocolHelp.hidden,false);
  nodes.proxyKind.value='http';
  nodes.proxyKind.onchange();
  assert.equal(nodes.protocolHelp.hidden,true);
  nodes.cancelProxy.onclick();
  state.proxy_server.kind='http';
  radios.mode.value='browser';
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.backendBox.hidden,true);
  assert.equal(nodes.manualLabel.textContent,'All programs');
  await nodes.start.onclick();
  assert.equal(requests.at(-1).mode,'browser');
  assert.equal('backend' in requests.at(-1),false);
  radios.mode.value='manual';
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.backendBox.hidden,false);
  assert.equal(nodes.backend.value,'ethernet');
  nodes.backend.value='packet';
  nodes.backend.onchange();
  await nodes.start.onclick();
  assert.equal(requests.at(-1).backend,'packet');
  state.proxy_server.kind='socks5';
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.backendBox.hidden,false);
  assert.equal(nodes.transport.disabled,false);
  state.backend_options=false;
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.backendBox.hidden,true);
  await nodes.start.onclick();
  assert.equal('backend' in requests.at(-1),false);
  context.fetch=originalFetch;
  radios.mode.value='manual';
  state.proxy_server.kind='socks5';
  vm.runInContext('openProxyEditor()',context);
  assert.equal(nodes.proxyPassword.value,'');        // the saved password is never filled in
  assert.match(nodes.proxyPassword.placeholder,/leave blank to keep/);
  assert.equal(nodes.start.disabled,true);           // not while the editor is open
  state.traffic={tcp:"proxy",udp:"block",program_mode:"all",programs:"",ip_mode:"all",ips:"",egress:"auto"};
  state.programs=["C:\\Apps\\test.exe", "C:\\Apps\\other.exe", "c:\\apps\\test.exe"];
  context.document.createElement=()=>({append(...items){this.box=items[0];this.textContent=items[2].textContent;}});
  Object.assign(nodes.programList,{
    replaceChildren(){this.children=[];}, append(row){this.children.push(row);},
    querySelectorAll(){return this.children.map(row=>row.box).filter(box=>box.checked);}
  });
  Object.assign(nodes.programPicker,{showModal(){this.open=true;},close(){this.open=false;}});
  await vm.runInContext('proxyEditing=false; refresh()',context);
  assert.equal(nodes.transport.value,"tcp");
  nodes.transport.value="udp";
  nodes.transport.onchange();
  assert.equal(nodes.tcp.value,"block");
  assert.equal(nodes.udp.value,"proxy");
  assert.equal(nodes.start.disabled,false);
  assert.equal(nodes.start.textContent,"Save and start proxy");
  nodes.transport.value="both";
  nodes.transport.onchange();
  assert.equal(nodes.tcp.value,"proxy");
  assert.equal(nodes.udp.value,"proxy");
  state.packet_system=false;
  await vm.runInContext("refresh()",context);
  assert.equal(nodes.start.disabled,true);
  assert.match(nodes.startReason.textContent,/older copy/);
  state.packet_system=true;
  nodes.transport.value="tcp";
  nodes.transport.onchange();
  await nodes.pickPrograms.onclick();
  assert.equal(nodes.programPicker.open,true);
  assert.equal(nodes.programList.children.length,2);
  nodes.programSearch.value="other";
  nodes.programSearch.oninput();
  assert.equal(nodes.programList.children[0].hidden,true);
  nodes.programList.children[1].box.checked=true;
  nodes.usePrograms.onclick();
  assert.equal(nodes.program_mode.value,"only");
  assert.equal(nodes.programs.value,state.programs[1]);
  assert.equal(nodes.start.disabled,true);
  state.running=true;
  state.role='proxy';
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.downloads.hidden,false);
  const calls=[];
  context.fetch=async (url,options)=>{
    if (url!='/api/downloads') return {ok:true,json:async()=>state};
    const data=JSON.parse(options.body);
    calls.push(data);
    return {ok:true,json:async()=>data.action==='start'?{id:'testjob1'}:[]};
  };
  Object.assign(nodes.jobs,{replaceChildren(){}});
  nodes.downloads.open=true;
  nodes.fileUrl.value='https://example.com/file.zip';
  nodes.filePriority.value='high';
  nodes.fileLimit.value='512';
  await nodes.addJob.onclick();
  assert.equal(calls[0].action,'start');
  assert.equal(calls[0].priority,'high');
  assert.equal(calls[0].limit,'512');
  assert.equal(calls[1].action,'list');
  assert.equal(nodes.fileUrl.value,'');
  // Host Proxy: the role hides the other roles' settings, opens the port and login
  // editor once with a random port and login, and shows the password only on request.
  const sent=[];
  context.fetch=async (url,options)=>{
    const data=JSON.parse(options.body); sent.push([url,data]);
    if (url==='/api/host_proxy') state.host_proxy={port:Number(data.port),user:data.user,password_saved:true};
    if (url==='/api/host_login') return {ok:true,json:async()=>({port:state.host_proxy.port,user:state.host_proxy.user,password:'p4ssw0rdXYZ'})};
    return {ok:true,json:async()=>state};
  };
  Object.assign(state,{running:false, starting:false, role:'', preferred:'server', host_proxy:null});
  radios.role.value='server';
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.serverFields.hidden,false);
  assert.equal(nodes.endFields.hidden,true);
  assert.equal(nodes.mainFields.hidden,true);
  assert.equal(nodes.serverEditor.hidden,false);
  const port=Number(nodes.serverPort.value);
  assert.ok(Number.isInteger(port) && port>=20000 && port<49152);
  assert.match(nodes.serverUserInput.value,/^u[a-z2-9]{7}$/);
  assert.match(nodes.serverPassword.value,/^[A-Za-z2-9]{20}$/);
  const firstPassword=nodes.serverPassword.value;
  nodes.generateLogin.onclick();
  assert.notEqual(nodes.serverPassword.value,firstPassword);
  assert.equal(nodes.start.disabled,true);
  assert.match(nodes.startReason.textContent,/Save the port and login/);
  await nodes.saveServer.onclick();
  const saves=()=>sent.filter(([url])=>url==='/api/host_proxy').map(([,data])=>data);
  assert.equal(saves()[0].port,String(port));
  assert.equal(saves()[0].keep_password,'0');
  assert.equal(nodes.serverEditor.hidden,true);
  assert.equal(nodes.serverPassword.value,'');
  assert.equal(nodes.start.disabled,false);
  assert.equal(nodes.serverAddr.textContent,'All network interfaces, port '+port);
  await nodes.showServer.onclick();
  assert.equal(nodes.serverShare.hidden,false);
  assert.match(nodes.serverText.value,new RegExp('Port: '+port+'\nUser name: '+state.host_proxy.user+'\nPassword: p4ssw0rdXYZ'));
  // Editing again hides the shared login and keeps the saved password when left empty.
  nodes.editServer.onclick();
  assert.equal(nodes.serverShare.hidden,true);
  assert.equal(nodes.serverPassword.value,'');
  await nodes.saveServer.onclick();
  assert.equal(saves()[1].keep_password,'1');
  // Running: Check exit IP is offered; editing, SOCKS5 login, terminal and downloads are not.
  Object.assign(state,{running:true, role:'server'});
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.check.hidden,false);
  assert.equal(nodes.editServer.disabled,true);
  assert.equal(nodes.serverHint.hidden,false);
  assert.equal(nodes.showSocks.hidden,true);
  assert.equal(nodes.terminal.hidden,true);
  assert.equal(nodes.downloads.hidden,true);
  assert.match(html, /value="proxy">Proxy<small>/);
  assert.match(html, /value="server">Host Proxy</);
  assert.match(html, /value="client">Local Proxy</);
  // Local Proxy: Local's routes through another PC's Host Proxy. The editor opens once,
  // takes the Host Proxy's shared login text, and the ! button explains the app setup.
  context.fetch=async (url,options)=>{
    const data=JSON.parse(options.body); sent.push([url,data]);
    if (url==='/api/local_proxy') state.local_proxy={host:data.host,port:Number(data.port),user:data.user,password_saved:true,direct_ips:[]};
    return {ok:true,json:async()=>state};
  };
  Object.assign(state,{running:false, role:'', preferred:'client', local_proxy:null, packet_system:true, local:'127.0.0.1:1080'});
  radios.role.value='client'; radios.mode.value='apps';
  vm.runInContext('trafficDirty=false',context);   // earlier sections left unsaved edits
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.endFields.hidden,false);
  assert.equal(nodes.serverFields.hidden,true);
  assert.equal(nodes.proxyView.hidden,true);
  assert.equal(nodes.inputBox.hidden,true);
  assert.equal(nodes.addressView.hidden,true);
  assert.equal(nodes.clientEditor.hidden,false);
  assert.equal(nodes.start.disabled,true);
  assert.match(nodes.startReason.textContent,/Save the Host Proxy/);
  nodes.clientPaste.value='Address: 203.0.113.9\nPort: 24567\nUser name: ubob1234\nPassword: Abc23456789Defghjkmn\nProtocol: SOCKS5 or HTTP';
  nodes.clientPaste.oninput();
  assert.deepEqual([nodes.clientHost.value,nodes.clientPort.value,nodes.clientUser.value,nodes.clientPassword.value],
                   ['203.0.113.9','24567','ubob1234','Abc23456789Defghjkmn']);
  assert.equal(nodes.clientPaste.value,'');
  await nodes.saveClient.onclick();
  const clientSaves=sent.filter(([url])=>url==='/api/local_proxy').map(([,data])=>data);
  assert.deepEqual(clientSaves[0],{host:'203.0.113.9',port:'24567',user:'ubob1234',password:'Abc23456789Defghjkmn',keep_password:'0',direct_ips:''});
  assert.equal(nodes.clientEditor.hidden,true);
  assert.equal(nodes.clientPassword.value,'');
  assert.equal(nodes.clientAddr.textContent,'203.0.113.9:24567 \u00b7 ubob1234');
  assert.equal(nodes.start.disabled,false);
  assert.equal(nodes.modes.hidden,false);
  assert.equal(nodes.appsChoice.hidden,false);
  assert.equal(radios.mode.value,'apps');
  assert.match(nodes.appsHint.textContent,/without a login/);
  nodes.clientHelp.hidden=true;
  nodes.clientInfo.setAttribute=function(name,value){this[name]=value;};
  nodes.clientInfo.onclick();
  assert.equal(nodes.clientHelp.hidden,false);
  assert.equal(nodes.clientInfo['aria-expanded'],'true');
  assert.equal(nodes.clientSocksPort.textContent,'1080');
  // Looking at Host Proxy, where no Route is shown, keeps Local Proxy's per-app route.
  radios.role.value='server';
  await vm.runInContext('render()',context);
  assert.equal(radios.mode.value,'apps');
  radios.role.value='client';
  await vm.runInContext('render()',context);
  sent.length=0;
  await nodes.start.onclick();
  assert.deepEqual(sent.find(([url])=>url==='/api/start')[1],{role:'client',code:'',mode:'apps'});
  // All programs: Local Proxy's IP filter works there; a program filter can't, so Start says so.
  state.traffic={tcp:"proxy",udp:"proxy",program_mode:"all",programs:"",ip_mode:"only",ips:"8.8.8.0/24",egress:"auto"};
  radios.mode.value='manual';
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.start.disabled,false);
  state.traffic={...state.traffic,program_mode:"only",programs:"C:\\Apps\\game.exe"};
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.start.disabled,true);
  assert.match(nodes.startReason.textContent,/can't filter by program/);
  radios.mode.value='apps';
  await vm.runInContext('render()',context);
  assert.equal(nodes.start.disabled,false);
  state.traffic={...state.traffic,program_mode:"all",programs:"",ip_mode:"all",ips:""};
  await vm.runInContext('refresh()',context);
  // Running: no SOCKS5 login to show (apps need none), and the Host Proxy can't be edited.
  Object.assign(state,{running:true, role:'client', mode:'apps'});
  await vm.runInContext('refresh()',context);
  assert.equal(nodes.showSocks.hidden,true);
  assert.equal(nodes.editClient.disabled,true);
  assert.equal(nodes.clientHint.hidden,false);
  assert.equal(nodes.check.hidden,false);
  console.log('Panel status, protocol and routing choices, program picker and cancellation tests passed.');
})().catch(e=>{console.error(e);process.exitCode=1;});



