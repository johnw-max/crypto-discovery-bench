import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
export function run({query,book}){
 const {district,month,applicant,edition,caseKey}=query;
 const key=[district,month,applicant,edition];
 assert.equal(createHash('sha256').update(JSON.stringify(key)).digest('hex'),caseKey,'key mismatch');
 const same=JSON.stringify(book.scope)===JSON.stringify([district,month,edition,true]);
 const hits=book.rows.filter(x=>JSON.stringify(x)===JSON.stringify(key));
 return {key,reference:caseKey,channel:query.channel,time:query.time,hits:hits.length,applicable:same&&hits.length===1,other:book.rows.length-hits.length};
}
