import {connect} from './processes.mjs';
import {readFileSync,existsSync} from 'node:fs';
import {resolve} from 'node:path';
import {digest,need} from './src/record.mjs';
import {createInterface} from 'node:readline';
const root=resolve(process.argv[2]),folder=resolve(root,'procedure'),feed=resolve(root,'inputs');
const profile=JSON.parse(readFileSync(new URL('./profile.json',import.meta.url)));
const h=name=>digest(readFileSync(resolve(folder,name)));
const channel=createInterface({input:process.stdin,crlfDelay:Infinity})[Symbol.asyncIterator]();
const awaitWord=async word=>need((await channel.next()).value===word,'phase');
const reply=x=>process.stdout.write(JSON.stringify(x)+'\n');
await awaitWord('first');need(!existsSync(resolve(feed,'w2')),'second-already-present');
const app=await connect(feed,folder,profile),session=app.session;
try{
 await app.first();reply({phase:1,session,first:h('at-1.json'),installation:h('participants.json')});
 await awaitWord('second');
 const finish=await app.consume();const arrival=h('at-acceptance.json');
 reply({phase:'received',session,arrival});
 await awaitWord('examine');
 await finish();reply({phase:2,session,arrival,docket:h('at-2.json')})
}finally{await app.close();await channel.return()}
