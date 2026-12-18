// Coordinator IO stays outside the application folders.
import {resolve} from 'node:path';
import {createInterface} from 'node:readline';
import {begin} from './bridge/timed.mjs';
import {digest} from './src/protocol.mjs';
import {readFileSync,writeFileSync} from 'node:fs';
const root=resolve(process.argv[2]), location=resolve(root,'procedure');
const h=p=>digest(readFileSync(resolve(location,p)));
const save=(p,v)=>writeFileSync(resolve(location,p),JSON.stringify(v,null,2)+'\n',{flag:'wx'});
const respond=data=>process.stdout.write(JSON.stringify(data)+'\n');
const next=createInterface({input:process.stdin,crlfDelay:Infinity})[Symbol.asyncIterator]();
async function expect(phase){
 const line=await next.next();
 if(line.done||line.value!==phase)throw Error('window sequence')
}
let session;
try{
 await expect('first');
 session=await begin(resolve(root,'inputs/w1'),location);
 respond({phase:1,session:session.sealed.session,first:h('at-1.json'),installation:h('participants.json')});
 await expect('second');
 const receipt=await session.accept(resolve(root,'inputs/w2'),'06:09');
 const arrival=h('at-acceptance.json');
 respond({phase:'received',session:session.sealed.session,arrival});
 await expect('examine');
 await receipt.review();
 respond({phase:2,session:session.sealed.session,arrival,docket:h('at-2.json')})
}finally{
 if(session)save('exits.json',await session.close());
 await next.return()
}
