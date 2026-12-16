// Local-only controlled test of the PDF's size and connection-count matrix.
import {execFileSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {once} from 'node:events';
import {mkdtemp,readFile,rm} from 'node:fs/promises';
import {createServer} from 'node:http';
import {createServer as https} from 'node:https';
import {connect} from 'node:net';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {setDefaultCACertificates} from 'node:tls';
import {download} from './download.ts';

const temp=await mkdtemp(join(tmpdir(),'paired-range-matrix-'));
execFileSync(join(import.meta.dirname,'python.exe'),['-B',join(import.meta.dirname,'fixture_cert.py'),temp]);
const cert=await readFile(join(temp,'origin-test.pem'),'utf8');
setDefaultCACertificates([cert]);
const buffer=Buffer.alloc(256*1024,83);
let size=0,requests=0;
const origin=https({cert,key:await readFile(join(temp,'origin-test.key'))},async(req,res)=>{
  const range=/^bytes=(\d+)-(\d+)$/.exec(req.headers.range);
  if(!range){res.writeHead(400);res.end();return;}
  const first=Number(range[1]),last=Number(range[2]);
  requests++;
  res.writeHead(206,{etag:'"file-'+size+'"','content-length':last-first+1,'content-range':'bytes '+first+'-'+last+'/'+size});
  for(let at=first;at<=last;at+=buffer.length){
    if(!res.write(buffer.subarray(0,Math.min(buffer.length,last-at+1))))await once(res,'drain');
  }
  res.end();
});
const gateway=createServer();
gateway.on('connect',(req,down)=>{
  if(req.url!=='1.1.1.1:443')return down.destroy();
  const up=connect(origin.address().port,'127.0.0.1',()=>{
    down.write('HTTP/1.1 200 OK\r\n\r\n');
    down.pipe(up).pipe(down);
  });
  up.on('error',()=>down.destroy());
  down.on('error',()=>up.destroy());
});
for(const server of [origin,gateway]){
  server.listen(0,'127.0.0.1');
  await once(server,'listening');
}
try{
  for(const mb of [10,100,500]){
    size=mb*1_000_000;
    const hash=createHash('sha256');
    for(let at=0;at<size;at+=buffer.length)hash.update(buffer.subarray(0,Math.min(buffer.length,size-at)));
    const digest=hash.digest('hex');
    for(const workers of [1,2,4,8,16]){
      const file=join(temp,mb+'-'+workers+'.bin');
      requests=0;
      const cpu=process.cpuUsage(),start=performance.now();
      let first;
      await download(new URL('https://1.1.1.1/file'),file,digest,undefined,{
        routes:()=>[gateway.address().port],workerCount:workers,progress:()=>{first??=performance.now();}
      });
      const delta=performance.now()-start,used=process.cpuUsage(cpu);
      console.log(JSON.stringify({mb,workers,requests,mbps:+(size*8/delta/1000).toFixed(1),
        first_ms:Math.round(first-start),cpu_ms:Math.round((used.user+used.system)/1000),
        rss_mib:Math.round(process.memoryUsage().rss/1048576)}));
      await rm(file);
    }
  }
}finally{
  origin.closeAllConnections();origin.close();gateway.close();
  if(dirname(temp)===tmpdir())await rm(temp,{recursive:true,force:true,maxRetries:3});
}
