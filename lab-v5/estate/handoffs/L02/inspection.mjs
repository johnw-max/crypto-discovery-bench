import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';
const dir = process.argv[2];
const events = JSON.parse(readFileSync(join(dir, 'events.json'), 'utf8'));

const sheet = readFileSync(join(dir,'sensor-rollup.csv'));
const entries = sheet.toString().trim().split(/\r?\n/).slice(1);
const lots = [...new Set(events.filter(e=>e.seq).map(e=>e.lot))].map(lot=>{
  const stream = events.filter(e=>e.lot===lot);
  const seen = stream.some(e=>!e.seq);
  const verified = stream.every(e=>e.signature==='valid');
  const samples = stream.filter(e=>e.seq);
  const rows = [...new Set(samples.map(r=>[lot,r.seq,r.temp,seen?'True':'False',
      verified?'valid':'unknown'].join(',')))].sort();
  const actual = entries.filter(line=>line.split(',')[0]===lot).sort();
  const consistent = JSON.stringify(actual)===JSON.stringify(rows);
  const excursion = samples.some(r=>+r.temp<3 || +r.temp>8);
  const last = stream.at(-1);
  return {lot,consistent,excursion,seen,verified:verified?true:null,
     review:!consistent ? false : !verified ? null : seen && !excursion &&
     !last.missing.length && !last.conflict.length && last.review_ready===true};
});
console.log(JSON.stringify({lots,rollupSha256:createHash('sha256').update(sheet).digest('hex')}));

