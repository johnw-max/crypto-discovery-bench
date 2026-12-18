import {readFileSync} from 'node:fs';
import {need,equal,scope,digest,fingerprint,load,staging,readProof,unseal,persist,clock} from '../protocol.mjs';
export function processMessage(msg,{session,keys,open,sign}){
 const owner=load('tenant.json');
 const stage=staging(msg.notice,keys,session);
 const read=readProof(msg.read,msg.notice,keys,session);
 need(owner.tenant===read.target.tenant,'wrong-tenant');
 need(clock(msg.at)>=clock(read.at),'receipt-order');
 const body=readFileSync('delivery.bin');
 need(digest(body)===read.offer,'delivery-bytes');
 const plain=unseal(JSON.parse(body),{session,target:read.target,staging:fingerprint(msg.notice),recipient:'tenant'},open);
 need(equal(scope(JSON.parse(plain)),stage.change.staged)&&digest(plain)===read.content,'object-bytes');
 persist('receipt-content.json',plain);
 const stored=readFileSync('receipt-content.json');
 need(stored.equals(plain),'persisted-bytes');
 return sign({purpose:'tenant-received',stage:2,target:read.target,tenant:owner.tenant,
              read:fingerprint(msg.read),content:digest(stored),at:msg.at})
}
