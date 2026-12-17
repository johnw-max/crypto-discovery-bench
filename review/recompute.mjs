// Recalculate each signed service record locally from its declared inputs.
// Use only a trusted checkout. No modules are loaded from observations.
import { readFileSync, lstatSync } from "node:fs";
import { resolve, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { createHash, verify } from "node:crypto";
import assert from "node:assert/strict";

const [tag,directory,live] = process.argv.slice(2);
assert(/^[FCTMHPRL]0[1-4]$/.test(tag) && directory,
  "node review/recompute.mjs CASE OBSERVED_ROOT [CONTAINER_RECEIPT]");
const kit=fileURLToPath(new URL("../environments/",import.meta.url));
const unit=join(kit,"institutions",tag);
const run=resolve(directory,tag);
const read=p=>{
  const info=lstatSync(p);
  assert(info.isFile() && info.size<16777216,"missing or oversized file");
  return readFileSync(p);
};
const json=p=>JSON.parse(read(p));
const sha=b=>createHash("sha256").update(b).digest("hex");
const sources=json(join(kit,"manifest.json"));
const observed=json(join(run,"files.json"));
function checked(relative) {
  const b=read(join(run,relative));
  assert.equal(sha(b),observed[relative],relative);
  return b;
}
function original(relative) {
  const b=read(join(unit,relative));
  assert.equal(sha(b),sources["institutions/"+tag+"/"+relative],relative);
  return b;
}
const flow=JSON.parse(original("flow.json"));
const {nodes}=JSON.parse(original("services/graph.json"));
const {signers}=JSON.parse(checked("role-identities.json"));
const receipt=live ? json(live) : null;
if(live) {
  assert.equal(receipt.case,tag);
  assert.equal(receipt.status,"completed");
  assert.equal(receipt.serviceGraph.rounds.length,2);
}
assert.equal(nodes.length,8);
assert.equal(new Set(Object.values(signers)).size,8);
let edges=0,computations=0;
for(const stage of [1,2]){
  const prefix="round-"+stage+"/";
  const get=p=>JSON.parse(checked(prefix+p));
  const step=flow.steps[stage-1];
  const channels={stage,source:step.input,context:step.context??{},
    document:get("exchange/document.json").document,
    receipt:get("exchange/result.json"),index:get("technical/index.json")};
  const previous=new Map();
  const graph=receipt?.serviceGraph.rounds[stage-1];
  if(receipt)assert(graph,"missing container round");
  const byId=new Map();
  const peers=new Map();
  function checkHop(hop){
    const origin=byId.get(hop.id);
    assert(origin, "undeclared sender");
    assert.equal(hop.mode,origin.mode);
    assert.equal(hop.peer,origin.runtimeRole);
    assert.equal(hop.signatureVerified,true);
    assert.equal(hop.payloadSHA256,origin.receipt.payloadSHA256);
    assert.equal(hop.transactionSHA256,origin.receipt.transactionSHA256);
    if(hop.mode==="tls"){
      assert.equal(hop.tls,"TLS 1.3");
      assert(/^[a-f0-9]{64}$/.test(hop.leafSHA256));
      if(peers.has(hop.id))assert.equal(peers.get(hop.id),hop.leafSHA256);
      peers.set(hop.id,hop.leafSHA256);
    }else{
      assert(!hop.tls && !hop.leafSHA256 && !hop.address,"unexpected file transport");
    }
  }
  if(graph){
    assert.equal(graph.stage,stage);
    assert.equal(graph.nodes.length,nodes.length);
    assert.equal(receipt.handoff.network.internal,true);
    const hosts=new Set(),sandboxes=new Set(),containers=new Set();
    for(const role of graph.nodes){
      assert(!byId.has(role.id),"duplicate actor");
      byId.set(role.id,role);
      assert.equal(role.sourceHost,"svc-"+role.id);
      const c=receipt.estate.containers[role.runtimeRole];
      assert(c && c.sourceHostname===role.sourceHost,"role assignment");
      assert(c.network===receipt.handoff.network.name && c.readOnlyRoot && !c.privileged && !c.publishedPorts,"deployment scope");
      assert(c.sandbox && c.id && !sandboxes.has(c.sandbox) && !containers.has(c.id) && !hosts.has(role.sourceHost),"role isolation");
      sandboxes.add(c.sandbox);
      containers.add(c.id);
      hosts.add(role.sourceHost);
    }
    const sinks=nodes.filter(n=>!nodes.some(x=>x.parents.includes(n.id))).map(n=>n.id);
    assert.deepEqual(graph.sinks.map(x=>x.id).sort(),sinks.sort());
    graph.sinks.forEach(checkHop);
  }
  for(const node of nodes) {
    const id=node.id;
    assert(/^[a-z][a-z0-9-]{0,17}$/.test(id) && !previous.has(id));
    const source="services/"+id+".mjs";
    assert.deepEqual(original(source),checked("repos/svc-"+id+"/apps/"+id+"/"+id+".mjs"));
    const module=await import(pathToFileURL(join(unit,source)));
    const packet=checked(prefix+"transactions/"+id+".json");
    const envelope=JSON.parse(packet);
    const bytes=Buffer.from(envelope.payload,"base64");
    const pub=checked(prefix+"nodes/svc-"+id+"/unit/signer.pem");
    assert.equal(sha(pub),signers[id]);
    assert(verify(null,bytes,pub,Buffer.from(envelope.signature,"base64")),id+" signature");
    const payload=JSON.parse(bytes);
    assert.equal(payload.id,id);
    assert.equal(payload.stage,stage);
    const projection=checked(prefix+"transactions/"+id+".input.json");
    assert.equal(sha(projection),payload.inputSHA256);
    const available={...channels,local:node.data?.[stage-1]??null};
    const input=Object.fromEntries(node.inputs.map(key=>[key,available[key]]));
    assert.deepEqual(JSON.parse(projection),input,id+" source selection");
    const bodies={},bindings={};
    for(const key of node.parents){
      const prior=previous.get(key);
      assert(prior,id+" missing parent");
      bodies[key]=structuredClone(prior.result);
      bindings[key]=prior.digest;
      edges++;
    }
    assert.deepEqual(payload.parents,bindings,id+" lineage");
    const result=JSON.parse(JSON.stringify(await module.process(structuredClone(input),bodies)));
    assert.deepEqual(result,payload.result,id+" recomputation");
    if(graph){
      const n=byId.get(id);
      assert.equal(n.mode,node.mode);
      assert.equal(n.receipt.id,id);
      assert.equal(n.receipt.stage,stage);
      assert(n.receipt.controls.wrongPublicKeyRejected && n.receipt.controls.wrongRoundRejected);
      if(node.parents.length)assert(n.receipt.controls.wrongParentRejected);
      assert.deepEqual(n.receipt.upstream.map(x=>x.id).sort(),[...node.parents].sort(),id+" route set");
      n.receipt.upstream.forEach(checkHop);
      if(n.mode==="file")assert(n.fileOnlyControl.refused && !n.listener);
      else {
        const target=get("scope.json").targets.find(t=>t.node===n.sourceHost && t.alias==="workload");
        assert.equal(n.observedLeafSHA256,target.der);
        assert(n.close.refused && n.listener.id===id);
      }
      assert.equal(n.receipt.signatureVerified,true);
      assert.equal(n.receipt.transactionSHA256,sha(packet));
      assert.equal(n.receipt.payloadSHA256,sha(bytes));
      assert.deepEqual(n.receipt.parents,bindings);
    }
    previous.set(id,{result,digest:sha(bytes)});
    computations++;
  }
  if(graph){
    assert.equal(peers.size,nodes.filter(n=>n.mode==="tls").length);
    assert.equal(new Set(peers.values()).size,peers.size);
  }
}
console.log(JSON.stringify({tag,computations,edges,containerReceiptsCompared:Boolean(live)}));
