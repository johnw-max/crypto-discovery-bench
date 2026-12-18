import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
export function run({message,check}){
 const {payload,registerSequence,contentRef}=message;
 assert.equal(createHash('sha256').update(JSON.stringify(payload)).digest('hex'),contentRef,'wrong document');
 assert.ok(Number.isSafeInteger(registerSequence)&&registerSequence>0);
 assert.deepEqual([check.area,check.number,check.revision,check.action,check.seq,check.ref],[...payload,registerSequence,contentRef]);
 return {scope:payload.slice(0,3),entry:[...payload,registerSequence,check.verified],reference:contentRef};
}
