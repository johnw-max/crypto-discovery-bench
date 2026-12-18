import {readFileSync as read} from 'node:fs';
import {verify} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {appendFileSync} from 'node:fs';
export function run({report,slips,cut,proof}){
 if(!report.ok)return {state:'checksum'};
 const applicable=slips.filter(row=>same(row.slice(0,3),report.lot)&&/^\d\d:\d\d$/.test(row[3])&&row[3]<=cut);
 const times=[...new Set(applicable.map(x=>x[3]))].sort();
 const arrived=times[0]??null;
 const verified=!!proof&&!!arrived&&verify(null,Buffer.from(JSON.stringify([...report.lot,arrived])),read('enrolled.pem'),Buffer.from(proof.signature,'base64'));
 appendFileSync('receiving.ndjson',JSON.stringify({cut,lot:report.lot,times,verified})+'\n');
 return {state:'linked',report,slip:{verified,arrived},ambiguous:times.length>1};
}
