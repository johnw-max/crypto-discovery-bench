import {createHash,verify,constants,createPublicKey} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {deepStrictEqual as eq,ok} from 'node:assert/strict';
const {desk,items,pins,seen}=JSON.parse(readFileSync(0));
const digest=b=>createHash('sha256').update(b).digest('hex');
const unpack=s=>Buffer.from(s,'base64');
const checked=[];
for(const x of items){
 const {label,body,signature,key}=x.proof;
 const raw=unpack(body),sig=unpack(signature);
 const pub=createPublicKey(key),spki=digest(pub.export({format:'der',type:'spki'}));
 eq(pins[label],spki,'key not enrolled');
 if(desk==='n713'){
   eq(label,'TS-08');eq(x.row.authority,label);
   eq(x.row.state,'registered');ok(x.row.at<=seen);
   eq(raw.toString(),['source','at','batch','digest','version','scope','authority','state'].map(k=>x.row[k]).join('|'));
 }else if(desk==='n744'){
   eq(label,'K-A1');eq(raw.toString(),'exercise legacy D191');
 }else{
   ok(['n858','n779'].includes(desk));eq(x.row.signer,label);eq(JSON.parse(raw),x.row);ok(x.row.started<=seen);
   eq(x.row.scope,desk==='n779'?'lab':'production');
   const entry=['batch','digest','version','scope','signer','process','started'].map(k=>x.row[k]);
   eq(x.ref.ref,entry,'wrong source');
   eq(x.ref.address,createHash('sha384').update(JSON.stringify(entry)).digest('hex'));
 }
 const pq=['K-A2','K-B2'].includes(label);
 eq(pub.asymmetricKeyType,pq?'ml-dsa-65':label==='K-A1'?'rsa':'ec');
 if(pub.asymmetricKeyType==='ec')eq(pub.asymmetricKeyDetails.namedCurve,'prime256v1');
 ok(verify(pq?null:'sha256',raw,label==='K-A1'?{key:pub,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:constants.RSA_PSS_SALTLEN_AUTO}:pub,sig),'invalid endorsement');
 checked.push({label,row:x.row,spki,payload:digest(raw),signature:digest(sig)});
}
console.log(JSON.stringify({desk,pid:process.pid,checked}));
