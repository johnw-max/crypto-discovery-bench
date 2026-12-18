import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
export function run({doc,policy,parts}){
 const [volume,copy,revision,members]=doc.manifest;
 const ref=createHash('sha256').update(JSON.stringify(doc.manifest)).digest('hex');
 assert.equal(ref,doc.manifestRef,'catalog id');
 assert.ok(members.length&&members.every(x=>x.trim()&&parts[x])&&new Set(members).size===members.length);
 const {scope,time,signed}=policy;
 const valid=volume===scope.volume&&copy===scope.copy&&revision===scope.revision&&scope.from<=time&&time<=scope.until;
 return {ref,volume,copy,revision,members,parts,from:scope.from,time,approval:signed,inScope:valid,eligible:valid&&signed===true};
}
