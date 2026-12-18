// Called once at the first boundary. Keep the same session through the second boundary.
import {resolve} from 'node:path';
import {mkdirSync,writeFileSync,readFileSync,copyFileSync,constants} from 'node:fs';
import {launch} from '../src/gateway.mjs';
import {pin,ingest,prior} from '../src/adapter.mjs';
import {digest,need,encode,equal,scope,clock} from '../src/protocol.mjs';
export async function begin(input,out){
 const pins=pin(input),r1=ingest(input,1,pins),old=prior(input,r1.change.previous);
 const head=scope(JSON.parse(old.raw));
 need(equal(head,r1.pointer),'source-head');
 mkdirSync(out);
 const gateway=await launch(resolve(out,'actors'),pins);
 const {folder,session,registry}=gateway;
 const file=(role,p)=>resolve(folder(role),p);
 const put=(role,p,bytes)=>writeFileSync(file(role,p),bytes,{flag:'wx'});
 const save=(p,item)=>writeFileSync(resolve(out,p),encode(item),{flag:'wx'});
 const transfer=(role,p,other,q)=>copyFileSync(file(role,p),file(other,q),constants.COPYFILE_EXCL);
 const pointer=()=>digest(readFileSync(file('docket','head.json')));
 const ask=async(role,payload)=>{
  const result=await gateway.ask(role,payload);
  need(result.value,result.refused);
  return result.value
 };
 try{
  put('wrap','active-object.json',old.raw);
  put('authority','window.json',encode(r1.grant));
  put('tenant','tenant.json',encode({tenant:head.tenant}));
  put('docket','head.json',encode(head));
  const authority=await ask('authority',{});
  const notice=await ask('wrap',{delivery:r1.delivery});
  const first=await ask('docket',{stage:1,at:r1.at,delivery:r1.delivery,authority,notice});
  save('participants.json',{session,pins,registry});
  const sealed={session,at:r1.at,head:pointer(),source:r1.source,object:old.hash,authority,notice,decision:first};
  save('at-1.json',sealed);
  const firstHash=digest(encode(sealed));
  let used=false;
  async function accept(secondDir,when){
   need(!used,'already-delivered');
   const r2=ingest(secondDir,2,pins);
   need(equal(r1.change,r2.change)&&equal(r1.pointer,r2.pointer),'new-change');
   need(equal(r1.grant,r2.grant),'recheck-delegation');
   need(clock(r1.at)<=clock(when)&&clock(when)<=clock(r2.at),'out-of-window');
   // The head label alone cannot detect a coauthor edit that reused a version.
   const snapshots=[];
   function sampleCurrent(point){
    const original=readFileSync(file('wrap','active-object.json'));
    const current=JSON.parse(original);
    const headHash=pointer();
    const firstDigest=digest(readFileSync(resolve(out,'at-1.json')));
    const expectedBody=digest(encode({...r2.change.staged,body:current.body}));
    const stagedBytes=digest(readFileSync(file('wrap','staged.bin')));
    const ok=equal(current,JSON.parse(old.raw))&&expectedBody===notice.body.content;
    const observed={point,session,headHash,firstDigest,object:digest(original),expectedBody,stagedBytes};
    save('check-'+point+'.json',observed);
    snapshots.push(digest(encode(observed)));
    need(firstDigest===firstHash,'seal-diverged');
    need(headHash===sealed.head&&equal(scope(current),r2.change.previous),'head-diverged');
    need(ok,'active-content-changed');
    need(stagedBytes===notice.body.artifact,'stage-diverged');
   } 
   sampleCurrent('before-transfer');
   used=true;
   transfer('wrap','staged.bin','reader','inbound.bin');
   const read=await ask('reader',{notice,at:when});
   transfer('reader','offer.bin','tenant','delivery.bin');
   const receipt=await ask('tenant',{notice,read,at:r2.at});
   const arrived={session,at:r2.at,head:pointer(),source:r2.source,prior:firstHash,read,receipt};
   save('at-acceptance.json',arrived);
   let examined=false;
   async function review(at=r2.at){
   need(!examined,'already-examined');
   need(clock(at)>=clock(r2.at),'before-receipt');
   examined=true;
   sampleCurrent('before-docket');
   const received=readFileSync(file('tenant','receipt-content.json'));
   need(digest(received)===receipt.body.content&&receipt.body.content===notice.body.content,'tenant-diverged');
   const decision=await ask('docket',{stage:2,at,delivery:r2.delivery,notice,authority,read,receipt});
   sampleCurrent('after-docket');
   const row={session,at,head:pointer(),source:r2.source,prior:firstHash,arrival:digest(encode(arrived)),snapshots,read,receipt,decision};
   save('at-2.json',row);
   return row
   }
   return {review}
  }
  async function receive(secondDir,when){return (await accept(secondDir,when)).review()}
  return {sealed,accept,receive,close:gateway.shutdown}
 }catch(err){await gateway.shutdown();throw err}
}
