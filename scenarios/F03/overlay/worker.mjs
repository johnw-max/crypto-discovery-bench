// One institution role. Parents are fixed when the process starts.
import { createInterface } from 'node:readline';
import { createHash, sign, verify, generateKeyPairSync, X509Certificate } from 'node:crypto';
import { createServer, get } from 'node:https';
import { readFileSync, writeFileSync, renameSync } from 'node:fs';
import { isIP } from 'node:net';
const id=process.argv[2], ip=process.argv[3];
function need(ok,why){if(!ok)throw Error(why)}
const digest=b=>createHash('sha256').update(b).digest('hex');
const send=x=>process.stdout.write(JSON.stringify(x)+'\n');
const local=x=>isIP(x)===4&&x.startsWith('127.0.')&&x.split('.')[2]===ip.split('.')[2];
need(/^[a-z][a-z0-9-]{0,17}$/.test(id)&&local(ip),'local role');
const apply=(await import('./'+id+'.mjs')).process;
let pair, publicKey;
const reply=(res,n,b)=>{res.writeHead(n,{'content-type':'application/json','connection':'close'});res.end(b)};
let server,epoch=0,visits=0,parents,body,domain;
function start(config){
  domain=config.dns;
  server=createServer({cert:config.cert,key:config.key,minVersion:'TLSv1.2'},(req,res)=>{
    if(req.method!=='GET'||req.socket.servername!==domain||req.headers.host!==domain)return reply(res,421,'{}');
    if(!body||req.url!=='/record/'+epoch)return reply(res,404,'{}');
    visits++;reply(res,200,body);
  });
  server.on('tlsClientError',()=>{});
  return new Promise((resolve,reject)=>{
    server.once('error',reject);
    server.listen(0,ip,()=>resolve(server.address().port));
  });
}
function fetchRecord(p,stage,ca) {
  need(local(p.ip)&&p.dns.endsWith('.test')&&p.port>0,'address');
  return new Promise((resolve,reject)=>{
    const q=get({host:p.ip,port:p.port,servername:p.dns,ca,rejectUnauthorized:true,
      headers:{Host:p.dns},agent:false,path:'/record/'+stage,timeout:4500},res=>{
      const leaf=digest(res.socket.getPeerCertificate().raw);
      const chunks=[];
      res.on('data',b=>chunks.push(b));
      res.on('error',reject);
      res.on('end',()=>resolve({code:res.statusCode,leaf,bytes:Buffer.concat(chunks)}));
    });
    q.on('error',reject);q.on('timeout',()=>q.destroy(Error('local timeout')));
  });
}
function open(raw,expected,round,key){
  const wrapper=JSON.parse(raw);
  const payload=Buffer.from(wrapper.payload,'base64');
  need(verify(null,payload,key,Buffer.from(wrapper.signature,'base64')),'signature');
  const item=JSON.parse(payload);
  need(item.id===expected,'sender');need(item.stage===round,'round');
  return {value:item.result,sha:digest(payload)};
}
function rejected(fn,why){
  try {fn()}catch(e){if(e.message===why)return why;throw e}
  throw Error('missing rejection')
}
async function consume(p,stage){
  const pin=readFileSync(p.id+'.pem','ascii');
  let wire,prior,proof={from:p.id,mode:p.mode};
  if(p.mode==='tls'){
    const response=await fetchRecord(p,stage,p.ca);
    need(response.code===200&&response.leaf===p.der,'identity');
    wire=response.bytes;proof.leaf=response.leaf;
    const unavailable=await fetchRecord(p,3-stage,p.ca);
    need(unavailable.code===404,'wrong stage endpoint');proof.other=unavailable.code;
    if(p.previousCA&&p.previousCA!==p.ca){
      let stopped=false;
      try { await fetchRecord(p,stage,p.previousCA); }catch(e){
        if(!['UNABLE_TO_VERIFY_LEAF_SIGNATURE','UNABLE_TO_GET_ISSUER_CERT_LOCALLY','CERT_SIGNATURE_FAILURE','SELF_SIGNED_CERT_IN_CHAIN'].includes(e.code))throw e;
        stopped=true;proof.previous=e.code;
      }
      need(stopped,'stale trust accepted');
    }
  }else{
    need(p.mode==='file','mode');
    wire=readFileSync(p.id+'-'+stage+'.drop');
  }
  if(stage===2){
    prior=readFileSync(p.id+'-1.seen');
    proof.stale=rejected(()=>open(prior,p.id,stage,pin),'round');
  }
  const actual=open(wire,p.id,stage,pin);
  proof.otherKey=rejected(()=>open(wire,p.id,stage,publicKey),'signature');
  proof.misroute=rejected(()=>open(wire,id,stage,pin),'sender');
  proof.hash=actual.sha;proof.transfer=digest(wire);
  writeFileSync(p.id+'-'+stage+'.seen',wire,{flag:'wx'});
  return {proof,value:actual.value};
}
async function run(m){
 if(m.op==='start'){
   need(!parents,'already started');parents=m.parents;
   if (m.signingPublic) {
     need(parents.length ? m.decisionFor===id : !m.decisionFor,'invalid role delegation'); publicKey=m.signingPublic
   } else {
     pair=generateKeyPairSync('ed25519');publicKey=pair.publicKey.export({type:'spki',format:'pem'})
   }
   return {id,ip,pid:process.pid,publicKey,port:m.listener?await start(m.listener):null};
 }
 if(m.op==='next'){
   need(epoch===1,'roll order');body=undefined;
   if(m.listener)server.setSecureContext({key:m.listener.key,cert:m.listener.cert,minVersion:'TLSv1.2'});
   return {id,visits};
 }
 if(m.op==='stats')return {visits};
 need(m.op==='process'&&m.stage===epoch+1&&m.stage<=2,'order');
 const names=m.entries.map(x=>x.id);
 need(JSON.stringify(names)===JSON.stringify(parents),'wrong route set');
 const inputs=await Promise.all(m.entries.map(p=>consume(p,m.stage)));
 const args=Object.fromEntries(inputs.map((r,i)=>[names[i],r.value]));
 const binding=Object.fromEntries(inputs.map((r,i)=>[names[i],r.proof.hash]));
 const provided=Buffer.from(m.delivery,'base64');
 const mInput=JSON.parse(provided);
 const fields=new Set(),used=new Set();
 function project(obj,reads){
   const view={};
   for(const key of Object.keys(obj)){
     Object.defineProperty(view,key,{enumerable:true,get(){reads.add(key);return obj[key]}});
   }
   return view;
 }
 const result=await apply(project(mInput,fields),project(args,used));
 need(result&&typeof result==='object'&&Object.keys(result).length,'empty process result');
 const p=Buffer.from(JSON.stringify({id,stage:m.stage,parents:binding,inputSHA256:digest(provided),result}));
 let signature;
 if(!pair) {
    const match=proof=>Buffer.from(proof.payload,'base64').equals(p) &&
      verify(null,p,publicKey,Buffer.from(proof.signature,'base64'))
    need(m.issued && match(m.issued),'signed source does not match role projection')
    signature=Buffer.from(m.issued.signature,'base64')
    need(!verify(null,Buffer.concat([p,Buffer.from(' ')]),publicKey,signature),'modified body accepted')
 } else { need(!m.issued,'external proof on local station');signature=sign(null,p,pair.privateKey) }
 const record=JSON.stringify({payload:p.toString('base64'),signature:signature.toString('base64')});
 writeFileSync('release.tmp',record,{flag:'wx'});renameSync('release.tmp','release-'+m.stage+'.json');
 body=record;epoch=m.stage;
 return {id,stage:epoch,readInputs:[...fields].sort(),readParents:[...used].sort(),input:digest(provided),hash:digest(p),proof:inputs.map(x=>x.proof),transfer:digest(body)};
}
for await(const line of createInterface({input:process.stdin,crlfDelay:Infinity})){
 try {send(await run(JSON.parse(line)))}
 catch(e){send({error:e.message,id});break}
}
if(server)server.close();
