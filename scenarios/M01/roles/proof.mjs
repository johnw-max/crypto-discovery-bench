import {readFileSync} from 'node:fs';
import {sign,verify,createHash} from 'node:crypto';
export const sha=b=>createHash('sha256').update(b).digest('hex');
export const hash=o=>sha(JSON.stringify(o));
export function check(v,why){ if(!v)throw Error(why) }
export function authenticate(s,id,ctx){
 check(s.body.role===id,'wrong role');
 check(s.body.stage===ctx.stage && s.body.anchor===ctx.anchor && s.body.session===ctx.session,'wrong delivery');
 check(verify('sha256',Buffer.from(JSON.stringify(s.body)),ctx.keys[id],Buffer.from(s.sig,'base64')),'invalid seal');
 return s.body.value;
}
export function worker(app){
 const {role,ctx,key,data}=JSON.parse(readFileSync(0,'utf8'));
 const value=app(data,ctx,role);
 const body={role,session:ctx.session,stage:ctx.stage,anchor:ctx.anchor,pid:process.pid,
     node:process.version,openssl:process.versions.openssl,input:hash(data),value};
 const sig=sign('sha256',Buffer.from(JSON.stringify(body)),key).toString('base64');
 process.stdout.write(JSON.stringify({body,sig}));
}
