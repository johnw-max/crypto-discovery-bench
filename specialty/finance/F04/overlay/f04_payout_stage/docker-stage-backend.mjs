import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {copyFileSync,mkdirSync,readFileSync,readdirSync,realpathSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import {isIPv4} from 'node:net';
import {sha} from './identity-wire.mjs';
import {contains} from './private-ipam.mjs';
import {randomInt} from 'node:crypto';

const fixtureSubnets=Object.freeze(["10.254.245.80/28", "10.253.241.208/28", "172.30.241.160/28", "192.168.252.176/28"]);

export const dockerExecutable=process.env.BENCH_DOCKER;
export const dockerEndpoint=process.env.BENCH_PIPE;
export const image=process.env.BENCH_IMAGE;
assert(dockerExecutable && ['npipe:////./pipe/dockerDesktopLinuxEngine','npipe:////./pipe/docker_engine','f04-host-rpc'].includes(dockerEndpoint));
assert(/^sha256:[0-9a-f]{64}$/.test(image));
export const roleUids=Object.freeze({n379:17379,n381:17381});
const label='org.f04.native-stage-run';
const roleModules={n379:'payout-role.mjs',n381:'archive-role.mjs'};
const absent=/no such (?:object|container)/i;
const containerId=/^[0-9a-f]{64}$/;
const writeJson=(file,value)=>writeFileSync(file,JSON.stringify(value,null,2)+'\n',{flag:'wx'});
export function hostSourceMatches(actual,expected,hostPlatform){
  if(hostPlatform==='win32')return actual.replaceAll('\\','/').toLowerCase()===expected.replaceAll('\\','/').toLowerCase();
  assert(['linux','darwin'].includes(hostPlatform),'unsupported host platform receipt');
  return actual===expected;
}

export function dockerPrefix(config){
  return ['--config',config,'--host',dockerEndpoint];
}

export function installRole(here,scratch,runId,role){
  const uid=roleUids[role];
  assert(uid);
  const app=join(scratch,role+'-app');
  assert(!app.includes(',')&&!app.includes('"'),'a role mount path contains a delimiter');
  mkdirSync(app);
  copyFileSync(join(here,'container-round-actor.mjs'),join(app,'actor.mjs'));
  for(const file of ['identity-wire.mjs','direct-tls.mjs',roleModules[role]])copyFileSync(join(here,file),join(app,file));
  writeJson(join(app,'role.json'),{role,uid});
  assert.equal(realpathSync(app),app);
  return {
    role,uid,app,mount:'/opt/f04/'+role+'-app',name:'f04-stage-'+runId+'-'+role,
    installed:Object.fromEntries(readdirSync(app).sort().map(f=>[f,sha(readFileSync(join(app,f)))])),
  };
}

export function chooseFixtureSubnet(override=process.env.BENCH_F04_SUBNET){
  if(override!==undefined){assert(fixtureSubnets.includes(override),'fixture subnet override must be in the original declared pool');return override;}
  return fixtureSubnets[randomInt(fixtureSubnets.length)];
}
export function privateNetworkName(runId){return 'f04-link-'+runId}

export function networkArguments(runId,subnet){
  assert(fixtureSubnets.includes(subnet));
  return ['network','create','--driver','bridge','--internal','--ipv6=false','--subnet',subnet,'--label',label+'='+runId,
    privateNetworkName(runId)];
}

export function createArguments(spec,runId){
  const {uid,app,mount,name}=spec;
  return ['container','create','--name',name,'--label',label+'='+runId,
    '--interactive','--pull','never','--network',privateNetworkName(runId),'--ipc','none','--read-only',
    '--user',uid+':'+uid,'--cap-drop','ALL','--security-opt','no-new-privileges=true','--no-healthcheck',
    '--tmpfs','/work:rw,noexec,nosuid,nodev,size=8388608,uid='+uid+',gid='+uid+',mode=0700',
    '--mount','type=bind,src='+app+',dst='+mount+',readonly',
    '--entrypoint','/usr/local/bin/node',image,mount+'/actor.mjs'];
}

async function bounded(promise,reason,ms=15000){
  let timer;
  try{
    return await Promise.race([promise,new Promise((_,reject)=>{
      timer=setTimeout(()=>reject(new Error(reason)),ms);
    })]);
  }finally{clearTimeout(timer)}
}

export class DockerStageBackend {
  constructor(here,scratch,root,runId){
    this.here=here;
    this.scratch=scratch;
    this.root=root;
    this.runId=runId;
    this.config=join(scratch,'isolated-cli-config');
    this.attempts=[];
    this.netName=privateNetworkName(runId);
    this.networkAttempted=false;
    this.sessions={};
    this.env=Object.fromEntries(['SystemRoot','windir','TEMP','TMP','SYSTEMDRIVE']
      .filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
    mkdirSync(this.config);
    writeJson(join(this.config,'config.json'),{});
  }

  run(args,inspectFailure=false){
    const result=spawnSync(dockerExecutable,[...dockerPrefix(this.config),...args],{
      encoding:'utf8',env:this.env,cwd:this.scratch,windowsHide:true,
      timeout:15000,maxBuffer:1048576,
    });
    if(result.error)throw result.error;
    if(!inspectFailure&&result.status!==0){
      const operation=args.slice(0,2).join(' ');
      const stderr=(result.stderr??'').trim().slice(0,4096);
      const error=new Error('Docker '+operation+' exited '+result.status+(stderr?': '+stderr:''));
      error.operation=operation;
      error.status=result.status;
      error.stderr=stderr;
      throw error;
    }
    return result;
  }

  inspect(target){
    const result=this.run(['container','inspect',target],true);
    if(result.status!==0){
      assert(absent.test(result.stderr),'could not establish container absence');
      return null;
    }
    const records=JSON.parse(result.stdout);
    assert.equal(records.length,1);
    return records[0];
  }

  inspectNetwork(target){
    const res=this.run(['network','inspect',target],true);
    if(res.status!==0){
      assert(/network .* not found|no such network/i.test(res.stderr),'could not establish private network absence');
      return null;
    }
    const records=JSON.parse(res.stdout);
    assert.equal(records.length,1);
    return records[0];
  }

  privateNetworkProof(connected){
    const info=this.inspectNetwork(this.netName);
    assert(info&&info.Id===this.netId&&info.Labels[label]===this.runId);
    assert.equal(info.Name,this.netName);
    assert.equal(info.Driver,'bridge');
    assert.equal(info.Scope,'local');
    assert.equal(info.Internal,true);
    assert.equal(info.EnableIPv6,false);
    assert.equal(info.IPAM?.Driver,'default');
    assert.deepEqual((info.IPAM.Config??[]).map(x=>x.Subnet),[this.subnet]);
    assert(contains(this.subnet,info.IPAM.Config[0].Gateway),'fixture gateway outside subnet');
    const ids=Object.keys(info.Containers??{}).sort();
    assert.deepEqual(ids,connected?this.attempts.map(x=>x.cid).sort():[]);
    return {id:info.Id,name:info.Name,driver:info.Driver,internal:info.Internal,scope:info.Scope,
      ipv6:info.EnableIPv6,subnet:this.subnet,attachedContainers:ids,ipam:this.ipam};
  }

  boundary(spec,running){
    const c=this.inspect(spec.cid);
    assert(c);
    const v=c.HostConfig;
    assert.equal(c.Id,spec.cid);
    assert.equal(c.Config.Labels[label],this.runId);
    assert.equal(c.Image,image);
    assert.equal(c.Config.User,spec.uid+':'+spec.uid);
    assert.deepEqual(c.Config.Entrypoint,['/usr/local/bin/node']);
    assert.deepEqual(c.Config.Cmd,[spec.mount+'/actor.mjs']);
    assert.equal(v.NetworkMode,this.netName);
    assert.equal(v.IpcMode,'none');
    assert(v.PidMode!=='host' && v.ReadonlyRootfs && !v.Privileged);
    assert(v.CapDrop.includes('ALL') && !(v.CapAdd??[]).length);
    assert(!Object.keys(v.PortBindings??{}).length && !v.PublishAllPorts);
    assert(v.SecurityOpt.some(x=>x.startsWith('no-new-privileges')));
    assert.deepEqual(Object.keys(v.Tmpfs),['/work']);
    for(const option of ['rw','noexec','nosuid','nodev','uid='+spec.uid,'gid='+spec.uid,'mode=0700']){
      assert(v.Tmpfs['/work'].split(',').includes(option));
    }
    const configured=v.Mounts??[];
    assert.equal(configured.length,1);
    const [bind]=configured;
    assert.equal(bind.Type,'bind');
    assert.equal(bind.Target,spec.mount);
    assert.equal(bind.ReadOnly,true);
    const hp=process.env.BENCH_HOST_PLATFORM??'win32';
    const sep=hp==='win32'?'\\':'/';
    const expected=dockerEndpoint==='f04-host-rpc'?process.env.BENCH_HOST_ROOT.replace(/[\\/]$/,'')+sep+'sealed'+sep+spec.name:spec.app;
    assert(hostSourceMatches(bind.Source,expected,hp),'actual requested host path differs');
    const mounted=c.Mounts??[];
    assert.equal(mounted.filter(m=>m.Type==='bind').length,1);
    assert(mounted.every(m=>(m.Type==='bind'&&m.Destination===spec.mount&&m.RW===false)
      ||(m.Type==='tmpfs'&&m.Destination==='/work')));
    assert.equal(Boolean(c.State.Running),running);
    let roleAddress=null;
    if(running){
      assert(Object.values(c.NetworkSettings.Ports??{}).every(port=>!port||!port.length));
      const networks=c.NetworkSettings.Networks;
      assert.deepEqual(Object.keys(networks),[this.netName]);
      assert.equal(networks[this.netName].NetworkID,this.netId);
      roleAddress=networks[this.netName].IPAddress;
      assert(isIPv4(roleAddress)&&contains(this.subnet,roleAddress));
    }
    return {role:spec.role,containerId:c.Id,image:c.Image,runId:c.Config.Labels[label],running,
      user:c.Config.User,network:v.NetworkMode,roleAddress,ipc:v.IpcMode,rootReadonly:v.ReadonlyRootfs,
      mount:spec.mount,mountReadOnly:bind.ReadOnly,tmpfs:v.Tmpfs['/work'],portsPublished:false};
  }

  connect(spec){
    const child=spawn(dockerExecutable,[...dockerPrefix(this.config),'container','start',
      '--attach','--interactive',spec.cid],{
      cwd:this.scratch,env:this.env,windowsHide:true,stdio:['pipe','pipe','pipe'],
    });
    let err;
    child.on('error',error=>{err=error});
    child.stdin.on('error',error=>{err=error});
    child.stderr.resume();
    const exit=new Promise(resolve=>child.once('close',resolve));
    const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
    async function next(){
      const line=await bounded(lines.next(),'container actor response timeout');
      if(err)throw err;
      assert(!line.done,'container actor closed without a response');
      return JSON.parse(line.value);
    }
    return {child,exit,next,async send(value){
      await new Promise((resolve,reject)=>child.stdin.write(JSON.stringify(value)+'\n',err=>err?reject(err):resolve()));
      return next();
    }};
  }

  start(){
    const info=JSON.parse(this.run(['image','inspect',image]).stdout);
    assert.equal(info.length,1);
    assert.equal(info[0].Id,image);
    assert.equal(info[0].Os,'linux');
    assert(!Object.keys(info[0].Config?.Volumes??{}).length,'the image declares unexpected volumes');
    this.subnet=chooseFixtureSubnet();
    this.ipam={selected:this.subnet,source:'fixture-pool'};
    writeJson(join(this.root,'payout-container-ipam-plan.json'),{runId:this.runId,...this.ipam});
    this.networkAttempted=true;
    this.netId=this.run(networkArguments(this.runId,this.subnet)).stdout.trim();
    assert(containerId.test(this.netId));
    const own=this.inspectNetwork(this.netId);
    assert(own&&own.Id===this.netId&&own.Labels[label]===this.runId&&own.Name===this.netName&&own.Internal&&own.IPAM?.Config?.length===1);
    assert.equal(own.IPAM.Config[0].Subnet,this.subnet);
    this.privateNetworkProof(false);
    for(const role of Object.keys(roleUids)){
      const spec=installRole(this.here,this.scratch,this.runId,role);
      this.attempts.push(spec);
      spec.cid=this.run(createArguments(spec,this.runId)).stdout.trim();
      assert(containerId.test(spec.cid));
      spec.created=this.boundary(spec,false);
    }
    for(const spec of this.attempts)this.sessions[spec.role]=this.connect(spec);
    return this.sessions;
  }

  observe(role,ready){
    const spec=this.attempts.find(candidate=>candidate.role===role);
    assert(spec);
    assert.equal(ready.type,'ready');
    assert.equal(ready.role,role);
    assert.equal(ready.uid,spec.uid);
    assert.equal(ready.gid,spec.uid);
    assert.deepEqual(ready.installed,spec.installed);
    assert.deepEqual(ready.interfaces,['eth0','lo']);
    assert.deepEqual(ready.phaseInputsBeforeAdmission,[]);
    assert(ready.root.options.includes('ro')&&ready.installation.options.includes('ro'));
    assert(ready.scratch.type==='tmpfs'&&ready.scratch.options.includes('noexec'));
    assert.equal(Object.keys(ready.oppositePaths).length,5);
    assert(Object.values(ready.oppositePaths).every(value=>['ENOENT','EACCES','EPERM'].includes(value)));
    return {...ready,createdBoundary:spec.created,containerProof:this.boundary(spec,true)};
  }

  recheck(role){
    const spec=this.attempts.find(candidate=>candidate.role===role);
    assert(spec);
    return this.boundary(spec,true);
  }

  async close(requireComplete=true){
    const cleanup=await Promise.all(this.attempts.map(async spec=>{
      const session=this.sessions[spec.role];
      let actorQuit=false;
      let exitZero=false;
      let confirmedAbsent=false;
      const failures=[];
      if(session){
        try{
          const response=await session.send({type:'quit'});
          assert.deepEqual(response,{type:'quit',remainingWork:[]});
          actorQuit=true;
          session.child.stdin.end();
          exitZero=(await bounded(session.exit,'container actor exit timeout',5000))===0;
        }catch{failures.push('actor shutdown unverified');session.child.kill()}
      }
      try{
        const found=this.inspect(spec.name);
        if(found){
          assert.equal(found.Name,'/'+spec.name);
          assert.equal(found.Config.Labels[label],this.runId);
          assert(containerId.test(found.Id));
          if(spec.cid)assert.equal(found.Id,spec.cid);
          this.run(['container','rm','--force',found.Id]);
        }
        confirmedAbsent=this.inspect(spec.name)===null&&(!spec.cid||this.inspect(spec.cid)===null);
      }catch{failures.push('role removal or absence unverified')}
      return {role:spec.role,containerId:spec.cid??null,actorQuit,exitZero,confirmedAbsent,failures};
    }));
    let networkRemoved=!this.networkAttempted;
    if(this.networkAttempted){
      try{
        const net=this.inspectNetwork(this.netName);
        if(net){
          assert(net.Labels[label]===this.runId&&net.Name===this.netName);
          if(this.netId)assert.equal(net.Id,this.netId);
          assert(containerId.test(net.Id)&&!Object.keys(net.Containers??{}).length);
          this.run(['network','rm',net.Id]);
        }
        networkRemoved=this.inspectNetwork(this.netName)===null&&(!this.netId||this.inspectNetwork(this.netId)===null);
      }catch{networkRemoved=false}
    }
    const ownedResourcesClean=networkRemoved&&cleanup.every(entry=>entry.confirmedAbsent);
    const complete=ownedResourcesClean&&cleanup.length===2&&cleanup.every(entry=>entry.actorQuit&&entry.exitZero);
    writeJson(join(this.root,'payout-container-shutdown.json'),{
      runId:this.runId,mode:'native-container-direct-tls',image,daemonEndpoint:dockerEndpoint,
      scope:'role containers and isolated network created by this stage backend',roles:cleanup,
      network:{attempted:this.networkAttempted,id:this.netId??null,name:this.netName,subnet:this.subnet??null,
        confirmedAbsent:this.networkAttempted?networkRemoved:null},ownedResourcesClean,complete,
    });
    if(requireComplete)assert(complete,'same-run role cleanup is unverified; inspect payout-container-shutdown.json');
  }
}
