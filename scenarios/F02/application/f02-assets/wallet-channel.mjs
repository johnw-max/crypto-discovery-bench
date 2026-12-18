import fs from 'node:fs';
import crypto from 'node:crypto';
import os from 'node:os';
import assert from 'node:assert/strict';
export {assert};
export const hash=b=>crypto.createHash('sha256').update(b).digest('hex');
export const bytes=x=>Buffer.from((JSON.stringify(x,null,2)+'\n').replaceAll('\n',os.EOL));
export const read=p=>fs.readFileSync(p);
export const put=(p,b)=>fs.writeFileSync(p,b,{flag:'wx'});
export const from64=x=>Buffer.from(x,'base64');
export const encoded=x=>x.toString('base64');

export function serve(job){
  let response, busy=false;
  process.on('disconnect',()=>process.exit(busy ? 2 : 0));
  process.on('message',async message=>{
    try {
      if(message.kind==='resume')return;
      if(message.kind==='response'){
        assert(response);
        const fn=response; response=null; fn(message);return;
      }
      assert(message.kind==='stage' && !busy);
      busy=true;
      const {stage,session}=message;
      const role=process.argv[1].endsWith('wallet-issuer.mjs')?'issuer':'consumer';
      const entry='wallet-'+role+'.mjs';
      put('round-'+stage+'/installed.json',bytes({stage,session,role,pid:process.pid,node:process.version,openssl:process.versions.openssl,
        files:{[entry]:hash(read(entry)), 'wallet-channel.mjs':hash(read('wallet-channel.mjs'))}}));
      const log=[];
      const invoke=async(action,b,opStatus)=>{
        const serial=log.length+1;
        const answer=await new Promise(resolve=>{
          assert(!response); response=resolve;
          process.send({kind:'call',stage,serial,action,input:encoded(b)});
        });
        const output=from64(answer.data);
        const binding={stage,session,pid:process.pid,serial,action,input:hash(b),status:opStatus,output:hash(output),bytes:output.length};
        assert.deepEqual(answer.observation,binding);
        if(opStatus!=='wrapped' && opStatus!=='accepted' && opStatus!=='historical_only')assert(!output.length);
        log.push(binding);return output;
      };
      const result=await job(message,invoke);
      put('round-'+stage+'/client-audit.json',bytes(log));
      busy=false;
      process.send({kind:'done',stage,pid:process.pid,result});
    } catch(err){
      process.send({kind:'error',reason:'worker failed',code:err.code||'invalid'},()=>process.exit(1));
    }
  });
}
