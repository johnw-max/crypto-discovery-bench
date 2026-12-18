import {readFileSync} from 'node:fs';
import {need,equal,scope,encode,digest,fingerprint,staging,seal,unseal,persist} from '../protocol.mjs';
export function processMessage(msg,{session,keys,open,sign}){
 const stage=staging(msg.notice,keys,session);
 const bytes=readFileSync('inbound.bin');
 need(digest(bytes)===stage.artifact,'staged-bytes');
 const target=stage.change.staged;
 const plain=unseal(JSON.parse(bytes),{session,target,changeRef:stage.change.changeRef,recipient:'reader'},open);
 need(digest(plain)===stage.content&&equal(scope(JSON.parse(plain)),target),'plaintext');
 const stagingDigest=fingerprint(msg.notice);
 const offer=encode(seal(plain,{session,target,staging:stagingDigest,recipient:'tenant'},keys.tenantKey));
 persist('offer.bin',offer);
 return sign({purpose:'isolation-return',stage:2,at:msg.at,staging:stagingDigest,target,content:digest(plain),offer:digest(offer)})
}
