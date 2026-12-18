import {source,need,immutable,ref,encode,minute,identity,same} from './protocol.mjs';
import {readFileSync,existsSync} from 'node:fs';
export function handle({round,issue},ctx){
 const inbox=source('permit-copy',round),stub=inbox.result;
 need(same(identity(issue),[stub.district,stub.number,stub.version]),'permit-register');
 need(stub.verified===true,'missing-attestation');
 const policy=JSON.parse(readFileSync('authority.json'));
 need(issue.district===policy.district,'issuer-district');
 const at=issue.issued;
 if(at===null)need(round===1&&issue.edition===policy.previous,'not-archived');
 else {
  need(round===2&&issue.edition===policy.release&&minute(at)>=minute(policy.open)&&minute(at)<=minute(policy.close),'outside-release');
  const preceding=ref([issue.district,issue.number,policy.previous]);
  need(existsSync('originals/'+preceding+'.json'),'no-prior-edition')
 }
 const stamp=ctx.sign({round,issue,kind:at===null?'archive-copy':'local-release',day:policy.day,issuerAuthority:ref(policy),permitRecord:inbox.digest});
 immutable('originals/'+ref(identity(issue))+'.json',encode(stamp));
 return stamp
}
