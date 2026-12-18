import {generateKeyPairSync,randomUUID,sign,constants} from 'node:crypto';
import {mkdirSync,writeFileSync,copyFileSync,readFileSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {authenticate,hash,check} from './roles/proof.mjs';
import {material,json,digest} from './sources.mjs';
export const programs={n746:'permit',n201:'gauge',n850:'review',n450:'gauge',n996:'review',n570:'ledger',n617:'history',n793:'reference'};
export const put=(p,x)=>writeFileSync(p,JSON.stringify(x,null,2)+'\n',{flag:'wx'});
const pair=rsa=>rsa?generateKeyPairSync('rsa',{modulusLength:2048}):generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const pub=k=>k.publicKey.export({type:'spki',format:'pem'});
export function office(out){
 const keys={},secret={},source={},session=randomUUID();
 const src=join(import.meta.dirname,'roles');
 for(const [role,program] of Object.entries(programs)){
   const kp=pair(role==='n996');
   keys[role]=pub(kp);secret[role]=kp.privateKey.export({type:'pkcs8',format:'pem'});
   const dir=join(out,'apps',role);mkdirSync(dir,{recursive:true});
   source[role]={};
   for(const f of ['proof.mjs',program+'.mjs']){
     copyFileSync(join(src,f),join(dir,f));
     check(digest(join(dir,f))===digest(join(src,f)),'source deployment');
     source[role][f]=digest(join(dir,f));
   }
   writeFileSync(join(dir,'signer.pem'),keys[role]);
 }
 const runInfo={session,keys,source,binary:digest(process.execPath),runtime:process.version};
 put(join(out,'enrollment.json'),runInfo);
 function invoke(role,ctx,data){
    const dir=join(out,'apps',role);
    for(const [f,h] of Object.entries(source[role]))check(digest(join(dir,f))===h,'worker drift');
    const raw=spawnSync(process.execPath,['--no-warnings',programs[role]+'.mjs'],{
      cwd:dir,input:JSON.stringify({role,ctx,data,key:secret[role]}),windowsHide:true,encoding:'utf8',
      env:{SystemRoot:process.env.SystemRoot??'',WINDIR:process.env.WINDIR??''},timeout:10000});
    if(raw.status!==0)throw Error('worker '+role+' '+String(raw.stderr || raw.error).slice(0,500));
    const envelope=JSON.parse(raw.stdout);
    authenticate(envelope,role,ctx);
    check(envelope.body.pid===raw.pid&&envelope.body.input===hash(data),'worker binding');
    return envelope;
 }
 function batch(name,stage,anchor){
   const ctx={stage,session,anchor,keys},dir=join(out,name);mkdirSync(dir);
   put(join(dir,'scope.json'),ctx);
   return (role,data,label=role)=>{
     const packet=invoke(role,ctx,data);
     put(join(dir,label+'.json'),{data,packet});
     return packet;
   };
 }
 return {batch,invoke,keys,session};
}
function archive(issuer,lot,version){
 const record=Buffer.from(JSON.stringify({lot,form:'retained inspection'}));
 const envelope=Buffer.concat([Buffer.from([version]),record]).toString('base64');
 return {envelope,sig:sign('sha256',record,{key:issuer.privateKey,padding:constants.RSA_PKCS1_PSS_PADDING,saltLength:32}).toString('base64')};
}
export function production(ops,basis,s,n,out){
 const name='work-'+n,run=ops.batch(name,n,s.anchor);
 put(join(out,name,'source.json'),s);
 const policy=Object.fromEntries(basis.lines.filter(line=>line[3]<=s.at).map(([id])=>[id,basis.policy[id]]));

 const drawings=json(join(material,'drawing.json')); const permit=run('n746',{policy,drawings,at:s.at});
 const data=!s.report.inspection && !basis.lines.slice(1).some(line=>line[3]<=s.at) ? [] : readFileSync(join(material,'measurements.csv'),'utf8').trim().split(/\r?\n/).slice(1).map(x=>x.split(','));
 for(const [index,[line,stored,active,reconnectAt,inspection,required,signers,lot]] of basis.lines.entries()){
   if(s.at<reconnectAt) continue;
   const drawing=drawings[line];
   const counterpart=index?s.second:null;
   const report=index?{line,package:counterpart?.link.active??active,reconnectAt:counterpart?.link.time??reconnectAt,inspection:counterpart?.qa.piece??inspection}:s.report;
   check(report.line===line && report.reconnectAt===reconnectAt&&active===report.package,'meter');
   const rows=data.filter(x=>x[0]===line&&x[2]===report.inspection);
   const gauge=run(drawing.sender,{permit,drawing,report,rows});
   const actual=counterpart?required.filter(r=>counterpart.qa.entries[r]):signers; const missing=required.filter(r=>!actual.includes(r)); const ticket=index?{lot,article:inspection,reconnected:!!reconnectAt,missing,state:missing.length?'awaiting-signoff':'quality-complete'}:s.ticket;
   const register=index?actual:s.register;
   const review=run(drawing.reviewer,{gauge,permit,drawing,ticket,register});
   run('n570',{review,drawing,ticket,permit,dbPath:'shift.db'},'n570-'+drawing.station);
 }
}
export function ancillary(ops,basis,out){
 const issuer=pair(true),key=pub(issuer);
 // Separate time axis. Never feed late reference events to the production docket.
 const run=ops.batch('archive-shift','retention',hash(basis.notes.filter(x=>['b08','b09','b10'].includes(x.id))));
 for(const [lot,version] of [['LOT-612',4],['LOT-721',3]]){
   const artifact=version===4?archive(issuer,lot,version):{envelope:Buffer.concat([Buffer.from([version]),Buffer.from('synthetic legacy wrapper')]).toString('base64')}; const receipt=run('n617',{archive:artifact,reader:4,key},'n617-'+lot);
   if(lot==='LOT-612')run('n793',{archive:receipt,connected:true,startSec:85800,endSec:86100,readingUm:10002,nominalUm:10000});
 }
}
