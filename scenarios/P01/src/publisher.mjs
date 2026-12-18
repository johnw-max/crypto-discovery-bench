import {source,ref,need,encode,digest,minute,filing} from './protocol.mjs';
import {verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
export function handle({round},ctx){
 const path='r'+round+'/',raw=readFileSync(path+'document.json'),rules=source('desk-rules',round);
 need(verify(null,raw,readFileSync(path+'source.pem'),readFileSync(path+'detached.sig')),'status-signature');
 const doc=JSON.parse(raw);
 need(doc.stage===round&&doc.name==='n320','status-window');
 const {district,batch,revocations,snapshotDigest}=doc.document;
 need(rules.result.listVerified===true&&district===rules.result.district,'district-attestation');
 need(snapshotDigest===ref({district,batch,revocations}),'snapshot-digest');
 need(Number.isInteger(batch)&&(Array.isArray(revocations)||revocations===null),'status-table');
 for(const row of revocations??[]){minute(row.time);need(Number.isInteger(row.version)&&row.version>0,'edition')}
 const packet=ctx.sign({round,district,batch,revocations,snapshotDigest,origin:digest(raw),ruleRecord:rules.digest});
 filing(packet,'bulletins');return packet
}
