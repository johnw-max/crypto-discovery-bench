import {connect,store,h} from './processes.mjs';
import {existsSync} from 'node:fs';
import {resolve} from 'node:path';
import {need} from './src/protocol.mjs';
import {createInterface} from 'node:readline';
const root=resolve(process.argv[2]),folder=resolve(root,'procedure'),feed=resolve(root,'inputs');
const f=name=>resolve(folder,name);
const channel=createInterface({input:process.stdin,crlfDelay:Infinity})[Symbol.asyncIterator]();
async function token(expect){need((await channel.next()).value===expect,'sequence')}
const reply=x=>process.stdout.write(JSON.stringify(x)+'\n');
await token('first');need(!existsSync(resolve(feed,'w2')),'preloaded-next-window');
const app=await connect(feed,folder),session=app.session;
try{
 const first=await app.collect(1);
 store(f('at-1.json'),{session,first,confirmed:await app.reconcile(first)});
 const initial=h(f('at-1.json'));
 reply({phase:1,session,first:initial,installation:h(f('participants.json'))});
 await token('second');
 need(initial===h(f('at-1.json')),'changed-first-window');
 const current=await app.collect(2);
 store(f('at-acceptance.json'),{session,current,prior:initial});
 const arrival=h(f('at-acceptance.json'));
 reply({phase:'received',session,arrival});
 await token('examine');
 need(h(f('at-acceptance.json'))===arrival,'change-after-delivery');
 store(f('at-2.json'),{session,arrival,confirmed:await app.reconcile(current)});
 reply({phase:2,session,arrival,report:h(f('at-2.json'))})
}finally{await app.stop();await channel.return()}
