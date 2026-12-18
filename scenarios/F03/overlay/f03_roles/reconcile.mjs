import { createHash, generateKeyPairSync } from 'node:crypto';
import { existsSync, readFileSync, writeFileSync, readdirSync, mkdtempSync, unlinkSync, rmdirSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';
import { DatabaseSync } from 'node:sqlite';
import { createInterface } from 'node:readline';

const root = import.meta.dirname;
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const emit = obj => process.stdout.write(JSON.stringify(obj) + '\n');
const work = mkdtempSync(join(tmpdir(), 'close-'));
process.umask(0o077);
const db = join(work, 'attestations.sqlite');
const snapshot = () => existsSync(db) ? sha(readFileSync(db)) : null;
const file = name => join(work, name);
const key = file('reconciliation.key');
const { privateKey, publicKey } = generateKeyPairSync('ed25519');
writeFileSync(key, privateKey.export({ type:'pkcs8', format:'pem' }), {flag:'wx',mode:0o600});
for (const name of ['mandate.pem','settlement.pem','operator.pem']) {
  writeFileSync(file(name),readFileSync(join(root,name)),{flag:'wx'});
}
let enrolled = false, remote;
import {fetchStatement} from './retrieve.mjs';
let count = 0;
emit({role:'n365', pid:process.pid, uid:process.getuid?.() ?? null, node:process.version,
  installed:Object.fromEntries(readdirSync(root).map(name=>[name,sha(readFileSync(join(root,name)))])),
  signer:Buffer.from(publicKey.export({type:'spki',format:'pem'})).toString('base64')});
const lines = createInterface({input:process.stdin,terminal:false});
try {
  for await (const line of lines) {
    const frame = JSON.parse(line);
    if (!enrolled) {
      const office=Buffer.from(frame.office,'base64');
      writeFileSync(file('exchange-office.pem'),office,{flag:'wx'});
      remote=frame.listener;
      enrolled=true;
      emit({enrolled:sha(office)});
      continue;
    }
    const stage=frame.stage;
    if (![1,2].includes(stage) || frame.office) throw Error('invalid stage or second enrollment');
    let actual;
    if(frame.pull){
      if('result' in frame || 'signature' in frame)throw Error('coordinator supplied exchange');
      const before=snapshot();
      actual=await fetchStatement(remote,stage);
      if(!actual.record){
        emit({refusal:'unavailable',before,after:snapshot(),wire:actual.wire,der:actual.der});continue;
      }
      if (actual.record.stage!==stage)throw Error('wrong statement');
      frame.result=actual.record.result;frame.signature=actual.record.signature;
    }
    for(const name of ['report','operator','result','mandate','signature']){
      writeFileSync(file(name),Buffer.from(frame[name],'base64'));
    }
    const grant=file('permit-'+(++count)+'.json');
    const before=snapshot();
    const action=spawnSync(process.execPath,[join(root,'auth.mjs'),'reconcile',String(stage),file('report'),
      file('operator'),file('result'),grant,file('mandate'),file('signature')],{
      cwd:work,env:{...process.env,NODE_NO_WARNINGS:'1'},encoding:'utf8',timeout:10000});
    if(action.error) throw action.error;
    const after=snapshot();
    if(action.status===3){
      if(before!==after || existsSync(grant)) throw Error('refusal changed the approval set');
      emit({refusal:action.stderr.trim(),exit:3,before,after,permitWritten:false,...(actual?{actual}:{})});
      continue;
    }
    if(action.status!==0) throw Error('native auth.mjs did not conclude');
    if(!actual)throw Error('positive result requires direct transfer');
    const reader=new DatabaseSync(db,{readOnly:true});
    let ledger;
    try {ledger=reader.prepare('SELECT stage,digest,production_count,exercise_count FROM approved ORDER BY stage').all();}
    finally {reader.close();}
    emit({actual,decision:JSON.parse(action.stdout),grant:readFileSync(grant).toString('base64'),ledger,before,after});
  }
} finally {
  for(const name of readdirSync(work)) unlinkSync(file(name));
  rmdirSync(work);
}
