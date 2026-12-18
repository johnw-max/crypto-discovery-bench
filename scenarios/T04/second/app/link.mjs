import {createHash,verify,sign,generateKeyPairSync} from 'node:crypto';
import {createInterface} from 'node:readline';
import {resolve} from 'node:path';
export const sha=(value,algorithm='sha256')=>createHash(algorithm).update(value).digest('hex');
export function requireValue(condition,reason){if(!condition)throw Error(reason)}
export function verifyOffer(packet,publicKey,stage,origin){
 const envelope=JSON.parse(packet), bytes=Buffer.from(envelope.message,'base64');
 requireValue(verify(null,bytes,publicKey,Buffer.from(envelope.signature,'base64')),'issuer');
 const signed=JSON.parse(bytes);
 requireValue(signed.stage===stage && envelope.stage===stage,'round');
 requireValue(signed.name===origin && envelope.name===origin,'issuer-role');
 const {offer,source_retained,context_reference}=signed.document;
 const {lane,transfer,session,epoch,target}=offer;
 requireValue([lane,transfer,session,target].every(v=>typeof v==='string'&&v.trim()) &&
              Number.isSafeInteger(epoch)&&epoch>0 && typeof source_retained==='boolean','offer-shape');
 requireValue(sha(JSON.stringify({lane,transfer,session,epoch,target}))===context_reference,'offer-context');
 return {offer,source_retained,context_reference,stage,digest:sha(bytes),wire:sha(packet)};
}
// Check the actual binary format of the P/Q context token, not just its checksum.
export function checkIndex(doc,index){
 const {offer,source_retained}=doc;
 const fields=[Buffer.from([1])];
 for(const [i,x] of [offer.lane,offer.transfer,offer.session,offer.target].entries()){
   const s=Buffer.from(x); requireValue(s.length<=255,'field-length');
   fields.push(Buffer.from([i+1,s.length]),s);
 }
 const epoch=Buffer.alloc(4);epoch.writeUInt32BE(offer.epoch);
 fields.push(Buffer.from([5,4]),epoch,Buffer.from([6,1,Number(source_retained)]));
 const rebuilt=Buffer.concat(fields);
 requireValue(rebuilt.toString('base64url')===index.controlToken &&
              sha(rebuilt,'sha512-256')===index.tokenSHA512_256 &&
              index.epoch===offer.epoch&&index.retainedFlag===Number(source_retained),'context-token');
 return index.tokenSHA512_256;
}
export function openTicket(ticket,key,role,doc){
 const bytes=Buffer.from(ticket.message,'base64');
 requireValue(verify(null,bytes,key,Buffer.from(ticket.signature,'base64')),'receipt-key');
 const row=JSON.parse(bytes);
 requireValue(row.role===role,'receipt-role');
 requireValue(row.stage===doc.stage && row.wire===doc.wire && row.context===doc.context_reference,
              'receipt-binding');
 return row;
}
export function serve(role,handler){
 const pair=generateKeyPairSync('ed25519');
 const emit=x=>process.stdout.write(JSON.stringify(x)+'\n');
 const localFiles=process.permission?.has('fs.read',resolve('origin.pem'));
 const peerRoles=['holder','receiver','charges'].filter(x=>x!==role);
 const otherAccess=peerRoles.filter(x=>process.permission?.has('fs.read',resolve('..',x,'origin.pem')));
 requireValue(localFiles&&otherAccess.length===0,'role-directory');
 emit({role,pid:process.pid,localFiles,otherAccess,publicKey:pair.publicKey.export({format:'pem',type:'spki'}).toString()});
 forEachLine();
 async function forEachLine(){
   for await(const text of createInterface({input:process.stdin,crlfDelay:Infinity})){
     try{
       const event=handler(JSON.parse(text));
       const bytes=Buffer.from(JSON.stringify({role,...event}));
       emit({message:bytes.toString('base64'),signature:sign(null,bytes,pair.privateKey).toString('base64')});
     }catch(e){emit({rejection:e.message})}
   }
 }
}
