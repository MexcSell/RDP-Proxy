const byId=id=>document.getElementById(id);
let token='', busy=false;
const list='/api/v1/downloads';
function showError(e){byId('error').textContent=e.message;}
async function request(url,method='GET',body,file=false){
  const response=await fetch(url,{method,body:body?JSON.stringify(body):undefined,
    headers:{authorization:'Bearer '+token,'content-type':'application/json'}});
  if(!response.ok)throw Error((await response.json()).error);
  return file?response:response.json();
}
function row(parent,text){
  const element=document.createElement('div');
  element.className='row';
  const span=document.createElement('span');
  span.textContent=text;
  element.append(span);
  byId(parent).append(element);
  return element;
}
function button(parent,title,fn){
  const element=document.createElement('button');
  element.textContent=title;
  element.onclick=async()=>{try{element.disabled=true;await fn();}catch(error){showError(error);}finally{element.disabled=false;}};
  parent.append(element);
}
const mib=x=>(x/1048576).toFixed(1)+' MiB';
async function save(job){
  if(!window.showSaveFilePicker)throw Error('Use Edge or Chrome for streamed file saving.');
  const handle=await showSaveFilePicker({suggestedName:job.id+'.download'});
  const result=await request(list+'/'+job.id+'/file','GET',undefined,true);
  await result.body.pipeTo(await handle.createWritable());
}
async function refresh(){
  if(busy)return;
  busy=true;
  try{
    const [jobs,nodes,events]=await Promise.all([list,'/api/v1/health','/api/v1/events'].map(path=>request(path)));
    const active=jobs.filter(job=>job.status==='DOWNLOADING');
    const sum=(rows,key)=>rows.reduce((n,row)=>n+(row.progress[key]||0),0);
    byId('running').textContent=active.length;
    byId('speed').textContent=(sum(active,'speed_bps')/1e6).toFixed(2)+' Mbps';
    byId('reused').textContent=mib(sum(jobs,'reused'));
    byId('retries').textContent=sum(jobs,'retries');
    for(const id of ['jobs','nodes','events'])byId(id).replaceChildren();
    for(const job of jobs){
      const p=job.progress, url=list+'/'+job.id;
      const item=row('jobs',job.id.slice(0,8)+' · '+job.status+' · '+job.priority+' · '+mib(p.received||0)+' received');
      if(p.total){
        const progress=document.createElement('progress');
        progress.max=p.total;
        progress.value=job.status==='COMPLETED'?p.total:Math.min(p.total,(p.received||0)+(p.reused||0));
        item.append(progress);
      }
      const actions={QUEUED:['pause','cancel'],DOWNLOADING:['pause','cancel'],PAUSED:['resume','cancel'],FAILED:['retry','cancel']};
      for(const action of actions[job.status]||[])button(item,action,async()=>{
        await (action==='cancel'?request(url,'DELETE'):request(url+'/'+action,'POST'));
        await refresh();
      });
      if(job.status==='COMPLETED')button(item,'Save',()=>save(job));
      button(item,'Segments',async()=>{
        const parts=await request(url+'/segments');
        const info=document.createElement('small');
        info.textContent=parts.map(s=>'#'+(s.slot+1)+' '+s.state+' ('+s.start_byte+'–'+s.end_byte+')').join(' · ')||'No recorded segments';
        item.append(info);
      });
    }
    if(!jobs.length)row('jobs','No jobs yet');
    for(const n of nodes)row('nodes','Loopback '+n.port+' · '+(n.latency_ms==null?'No samples':Math.round(n.latency_ms)+' ms · '+n.mbps.toFixed(2)+' Mbps · '+n.failures+' failures'));
    for(const event of events)row('events',new Date(event.created_at).toLocaleTimeString()+' · '+event.event+' · '+(event.job_id||'account'));
  }finally{busy=false;}
}
byId('login').onsubmit=async e=>{
  e.preventDefault();
  token=byId('token').value.trim();
  byId('token').value='';
  try{
    await refresh();
    byId('login').hidden=true;
    byId('view').hidden=false;
    byId('error').textContent='';
    const ws=new WebSocket('ws://'+location.host+'/events');
    ws.onopen=()=>ws.send(token);
    ws.onmessage=()=>{byId('live').textContent='Live';refresh().catch(showError);};
    ws.onclose=()=>{byId('live').textContent='Disconnected · reload to reconnect';};
  }catch(err){showError(err);}
};
byId('submit').onsubmit=async e=>{
  e.preventDefault();
  const body={url:byId('url').value.trim(),priority:byId('priority').value};
  if(byId('rate').value)body.bytesPerSecond=Number(byId('rate').value);
  try{await request(list,'POST',body);byId('url').value='';byId('error').textContent='';await refresh();}
  catch(error){showError(error);}
};
byId('disconnect').onclick=()=>location.reload();
