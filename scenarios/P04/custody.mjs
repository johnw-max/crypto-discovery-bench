import {verify} from 'node:crypto';
import {readFileSync as read} from 'node:fs';
export function run({received,closed}){
 const key=read('vault.pem');
 const matches=received.records.filter(r=>closed[r.ref]&&verify(null,Buffer.from(r.ref),key,Buffer.from(closed[r.ref],'base64')));
 const accepted=matches.filter(x=>matches.filter(y=>y.serial===x.serial).length===1);
 return {accepted,disputed:matches.length-accepted.length};
}
