import {createHash} from 'node:crypto';
import {crc32} from 'node:zlib';
import assert from 'node:assert/strict';
export function run({doc,index}){
 const {campus,date,session,ticket,revision,reference,trustsIssuer,reader}=doc;
 const type=reader==='mobile'?2:reader==='fixed'?1:0;
 assert.ok(type&&typeof trustsIssuer==='boolean'&&Number.isInteger(revision));
 const scope=[campus,date,session];
 const number=createHash('sha256').update(JSON.stringify([...scope,ticket,revision])).digest('hex');
 assert.equal(number,reference,'reference differs');
 const octets=Buffer.alloc(8);
 octets.writeUInt8(type);octets.writeUInt8(+trustsIssuer,1);
 octets.writeUInt16BE(revision,2);octets.writeUInt32BE(Date.parse(date+'T00:00:00Z')/86400000,4);
 const fields=[campus,session,ticket].flatMap(t=>{
    const b=Buffer.from(t);assert.ok(b.length<256);return [Buffer.from([b.length]),b];
 });
 const frame=Buffer.concat([octets,...fields]);
 const ok=index.frame_bytes===frame.length && index.reader_id===type && crc32(frame).toString(16).padStart(8,'0')===index.ticket_crc32;
 return {scope,ticket,reference,revision,reader,frame:ok,trustsIssuer};
}
