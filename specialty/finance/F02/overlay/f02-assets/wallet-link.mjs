import {fork} from 'node:child_process';
import readline from 'node:readline';
import assert from 'node:assert/strict';
// Only native Linux clients live here. They retain their own fork-bound channel.
const clients={},exits={},actors={};
const emit=x=>process.stdout.write(JSON.stringify(x)+'\n');
let requested=null,closing=false,failed=false;
const finish=()=>{
  closing=true;
  for(const c of Object.values(clients))if(c.connected)c.disconnect();
};
function fail(){
  if(!failed)emit({kind:'error'});
  failed=true; process.exitCode=1;finish();
}
for (const role of ['issuer','consumer']){
  const cwd=role==='issuer'?'../wallet-token-wrap':'../../decision/wallet-token-consumer';
  const child=fork('wallet-'+role+'.mjs',[],{cwd,execArgv:[],stdio:['ignore','ignore','inherit','ipc']});
  clients[role]=child;actors[role]=child.pid;
  child.on('message',msg=>{
    try{
      assert(requested===role && ['call','done','held'].includes(msg.kind));
      requested=null;
      emit({kind:'client',role,pid:child.pid,msg});
    }catch{fail();}
  });
  child.on('error',fail);
  child.on('exit',code=>{
    exits[role]=code;
    if(!closing || code!==0)fail();
    if(Object.keys(exits).length===2){
      if(!failed)emit({kind:'stopped',exits});
      rl.close();process.stdin.pause();
    }
  });
}
const rl=readline.createInterface({input:process.stdin});
rl.on('line',line=>{
  try{
    const x=JSON.parse(line);
    assert(!closing && requested===null);
    if(x.kind==='stop'){finish();return;}
    assert(x.kind==='route' && ['issuer','consumer'].includes(x.role));
    requested=x.role;clients[requested].send(x.message);
  }catch{fail();}
});
rl.on('close',finish);
emit({kind:'ready',actors,pid:process.pid,platform:process.platform,node:process.version,openssl:process.versions.openssl});
