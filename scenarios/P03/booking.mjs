import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
export function run({message,shelf}){
 const [item,pass,serial,destination,expires]=message.handoff;
 assert.equal(createHash('sha256').update(JSON.stringify(message.handoff)).digest('hex'),message.passRef,'handoff');
 const allowed=shelf.reportedVerification===true&&shelf.library===destination&&Date.parse(shelf.at)<Date.parse(expires);
 return {item,pass,serial,destination,expires,at:shelf.at,allowed,previous:shelf.active,ref:message.passRef};
}
