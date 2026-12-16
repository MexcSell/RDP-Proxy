import {pool,key,output} from './config.mjs';
import {buildApi,metrics} from './api.mjs';
const server=buildApi({pool,key,output});
server.listen(18771,'127.0.0.1',()=>console.log('Download Intelligence on http://127.0.0.1:18771'));
if(process.env.PAIRED_PUSH==='1'){
  setInterval(async()=>{
    try{
      const response=await fetch('http://127.0.0.1:19091/metrics/job/paired',{
        method:'PUT',body:await metrics(pool),redirect:'error',
        headers:{'Content-Type':'text/plain; version=0.0.4'},signal:AbortSignal.timeout(4000)});
      if(!response.ok)throw Error();
    }catch{console.error('Metrics push unavailable');}
  },15000).unref();
}
