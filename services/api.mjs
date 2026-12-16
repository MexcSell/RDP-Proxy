import { createServer } from 'node:http';
import { createReadStream } from 'node:fs';
import { readFile } from 'node:fs/promises';
import { pipeline } from 'node:stream/promises';
import { WebSocketServer } from 'ws';
import { change,createJob,hash,Fault,idValid,keyValid,transaction } from './core.mjs';

const root='/api/v1/downloads';
const list="SELECT j.id,j.status,j.priority,j.rate,j.progress,j.created_at,f.size,f.digest FROM download_jobs j LEFT JOIN download_files f ON f.job_id=j.id WHERE j.user_id=$1";
function respond(res,payload,status=200,type='application/json'){
  res.writeHead(status,{'cache-control':'no-store','content-type':type,'x-content-type-options':'nosniff',
    'content-security-policy':"default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'"});
  res.end(type==='application/json'?JSON.stringify(payload):payload);
}
async function json(req){
  if(req.headers['content-type']?.split(';')[0]!=='application/json')throw new Fault(415,'JSON required');
  let size=0;
  const chunks=[];
  for await(const chunk of req){
    if((size+=chunk.length)>4096)throw new Fault(413,'Request too large');
    chunks.push(chunk);
  }
  try{return JSON.parse(Buffer.concat(chunks).toString());}
  catch{throw new Fault(400,'Invalid JSON');}
}
export async function metrics(pool){
  const result=await pool.query("SELECT status,count(*) n,coalesce(sum((progress->>'received')::bigint),0) AS bytes,coalesce(sum((progress->>'reused')::bigint),0) AS reused,coalesce(sum((progress->>'retries')::int),0) AS retries FROM download_jobs GROUP BY status");
  const lines=result.rows.flatMap(r=>['n','bytes','reused','retries'].map(k=>'paired_jobs_'+k+'{status="'+r.status+'"} '+r[k]));
  lines.push('paired_gateway_rss_bytes '+process.memoryUsage().rss);
  return lines.join('\n')+'\n';
}
export function buildApi({pool,key,output}){
  async function account(token){
    if(!keyValid(token))throw new Fault(401,'Authentication required');
    const user=(await pool.query('SELECT u.id,u.domains,u.admin,b.bytes_per_second,b.disk_quota FROM users u JOIN bandwidth_policies b ON b.user_id=u.id WHERE u.enabled AND u.token_hash=$1',[hash(token)])).rows[0];
    if(!user)throw new Fault(401,'Authentication required');
    return user;
  }
  const clients=new Map();
  const ws=new WebSocketServer({noServer:true,maxPayload:256,perMessageDeflate:false});
  async function handle(req,res){
    const {method,url}=req;
    const asset=new Map([['/',['dashboard.html','text/html; charset=utf-8']],['/dashboard.js',['dashboard.js','text/javascript']],['/style.css',['style.css','text/css']]]).get(url);
    if(asset && method==='GET')return respond(res,await readFile(new URL(asset[0],import.meta.url)),200,asset[1]);
    const user=await account(/^Bearer ([0-9a-f]{64})$/.exec(req.headers.authorization??'')?.[1]);
    const now=Date.now();
    if(!clients.has(user.id))clients.set(user.id,{until:now+60000,n:0,streams:0});
    const active=clients.get(user.id);
    if(active.until<now){active.n=0;active.until=now+60000;}
    if(++active.n>120) throw new Fault(429,'Rate limit exceeded');
    if(url===root && method==='POST'){
      const body=await json(req);
      return respond(res,await transaction(pool,db=>createJob(db,key,user,body)),202);
    }
    if(url===root && method==='GET')return respond(res,(await pool.query(list+' ORDER BY created_at DESC LIMIT 100',[user.id])).rows);
    if(url==='/api/v1/health' && method==='GET')return respond(res,(await pool.query('SELECT * FROM proxy_nodes LEFT JOIN proxy_health USING(port) WHERE enabled')).rows);
    if(url==='/api/v1/events' && method==='GET')return respond(res,(await pool.query('SELECT seq,event,details,created_at,job_id FROM download_events WHERE user_id=$1 ORDER BY seq DESC LIMIT 100',[user.id])).rows);
    if(url==='/api/v1/metrics' && method==='GET' && user.admin){
      return respond(res,await metrics(pool),200,'text/plain; version=0.0.4');
    }
    const match=/^\/api\/v1\/downloads\/([a-f0-9-]+)(?:\/(pause|resume|retry|file|segments))?$/.exec(url);
    if(!match||!idValid(match[1]))throw new Fault(404,'Unknown route');
    const [,id,action]=match;
    if((method==='POST'&&['pause','resume','retry'].includes(action)) || (method==='DELETE'&&!action))
      return respond(res,await transaction(pool,db=>change(db,user.id,id,action??'cancel')));
    const job=(await pool.query(list+' AND j.id=$2',[user.id,id])).rows[0];
    if(!job||method!=='GET')throw new Fault(404,'Unknown job');
    if(!action)return respond(res,job);
    if(action==='segments')return respond(res,(await pool.query('SELECT * FROM download_segments WHERE job_id=$1 ORDER BY slot',[id])).rows);
    if(action==='file' && job.status==='COMPLETED'){
      if(active.streams>=2)throw new Fault(429,'Too many streams');
      active.streams++;
      try{
        res.writeHead(200,{'content-type':'application/octet-stream','content-length':job.size,'cache-control':'no-store',
          'content-disposition':'attachment; filename="'+id+'.download"'});
        await pipeline(createReadStream(output(id)),res);
      }finally{active.streams--;}
      return;
    }
    throw new Fault(409,'Unavailable action');
  }
  const server=createServer({headersTimeout:10000,requestTimeout:15000},(req,res)=>{
    handle(req,res).catch(err=>{
      if(res.headersSent)return res.destroy();
      if(err instanceof Fault)return respond(res,{error:err.message},err.status);
      if(err.code==='23505')return respond(res,{error:'Duplicate transfer'},409);
      respond(res,{error:'Service unavailable'},503);
    });
  });
  // Bound the listener while allowing 100 users an event socket and a REST request each.
  server.maxConnections=256;
  server.on('upgrade',(req,socket,head)=>{
    if(req.url!=='/events' || (req.headers.origin && req.headers.origin!=='http://'+req.headers.host))return socket.destroy();
    ws.handleUpgrade(req,socket,head,client=>{
      const timeout=setTimeout(()=>client.terminate(),4000);
      let timer;
      client.on('error',()=>client.terminate());
      client.once('close',()=>{clearTimeout(timeout);clearInterval(timer);});
      client.once('message',async data=>{
        const token=data.toString();
        let cursor='0',reading=false;
        const read=async()=>{
          if(reading || client.readyState!==1)return;
          reading=true;
          try{
            const user=await account(token);
            const events=(await pool.query('SELECT seq,event,job_id,details,created_at FROM download_events WHERE user_id=$1 AND seq>$2 ORDER BY seq LIMIT 100',[user.id,cursor])).rows;
            if(client.bufferedAmount>262144)return client.terminate();
            if(events.length){
              cursor=events.at(-1).seq;
              client.send(JSON.stringify(events));
            }
          }catch{client.close(1008);}
          finally{reading=false;}
        };
        try{
          const user=await account(token);
          cursor=(await pool.query('SELECT coalesce(max(seq),0) seq FROM download_events WHERE user_id=$1',[user.id])).rows[0].seq;
          if(client.readyState!==1)return;
          clearTimeout(timeout);
          client.send('[]');
          timer=setInterval(read,1000);
        }catch{client.close(1008);}
      });
    });
  });
  return server;
}
