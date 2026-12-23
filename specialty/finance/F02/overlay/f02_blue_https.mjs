// Checkout TLS receiver for the installed, byte-for-byte original Node CLI.
import {readFileSync as read, writeFileSync, mkdirSync} from "node:fs";
import {join} from "node:path";
import {createHash, X509Certificate} from "node:crypto";
import {createServer, request} from "node:https";
import {spawnSync} from "node:child_process";

const sha = bytes => createHash("sha256").update(bytes).digest("hex");
const encode = v => Buffer.from(JSON.stringify(v)+"\n");
const put = (dir,file,bytes) => writeFileSync(join(dir,file),bytes,{flag:"wx"});
const config = JSON.parse(read("local.json"));
const fingerprint = file => sha(new X509Certificate(read(file)).raw);
const clients = new Map(["client-buyer","client-blue","client-green"].map(id=>[fingerprint(id+".crt"),id]));
const host = "127.0.2.242";
const decision = "127.0.2.241";
const trust = read("issuer.crt");
const client = "client-blue";

function authorize(data,id) {
  return new Promise((resolve,reject)=>{
    const upstream = request({
      host:decision, localAddress:host, port:config.decision_port, method:"POST", path:"/authorize", agent:false,
      servername:"decision.test", rejectUnauthorized:true, ca:trust,
      cert:read(client+".crt"), key:read(client+".key"),
      headers:{Host:"decision.test","Content-Type":"application/json","Content-Length":data.length,
               "X-Target":"decision","X-Operation":id,Connection:"close"}
    },resp=>{
      const local_ip=resp.socket.localAddress, local_port=resp.socket.localPort, remote_ip=resp.socket.remoteAddress;
      if(local_ip!==host || remote_ip!==decision || resp.socket.remotePort!==config.decision_port) {
        reject(new Error("unexpected authorization socket"));return;
      }
      const parts=[], peer_cert=sha(resp.socket.getPeerCertificate().raw), tls=resp.socket.getProtocol();
      resp.on("data",part=>parts.push(part));
      resp.on("error",reject);
      resp.on("end",()=>{
        const body=Buffer.concat(parts);
        resolve({body,wire:{local_ip,local_port,remote_ip,client,client_cert:fingerprint(client+".crt"),peer_cert,tls,name:"decision.test",
                            port:config.decision_port,target_header:"decision",status:resp.statusCode,
                            request_sha:sha(data),response_sha:sha(body)}});
      });
    });
    upstream.setTimeout(8000,()=>upstream.destroy(new Error("decision timeout")));
    upstream.on("error",reject);
    upstream.end(data);
  });
}

const server=createServer({
  key:read("1/server.key"),cert:read("1/server.crt"),ca:trust,requestCert:true,rejectUnauthorized:true
}, async (req,res)=>{
  try {
    const id=req.headers["x-operation"];
    const length=Number(req.headers["content-length"]);
    if(req.method!=="POST" || !/^[A-Za-z0-9]{1,39}$/.test(id||"") || !(length>0 && length<=4096)){
      res.writeHead(400);res.end();return;
    }
    const stage=Number(read("stage","ascii")), out=join(config.events,id,"blue");
    mkdirSync(out);
    const parts=[];
    for await (const part of req) parts.push(part);
    const raw=Buffer.concat(parts);
    put(out,"received.json",raw);
    const client_cert=sha(req.socket.getPeerCertificate().raw);
    if(req.socket.localAddress!==host || req.socket.localPort!==server.address().port)throw new Error("incorrect blue listener");
    const receipt={local_ip:req.socket.localAddress,peer_ip:req.socket.remoteAddress,peer_port:req.socket.remotePort,role:"blue",pid:process.pid,stage,client:clients.get(client_cert),client_cert,
      local_cert:fingerprint("1/server.crt"),request_sha:sha(raw),port:server.address().port,
      tls:req.socket.getProtocol(),target:req.headers["x-target"],operation:id,at_ms:Date.now()};
    function respond(status,obj) {
      const body=encode(obj);
      put(out,"reply.json",body);
      put(out,"receipt.json",encode({...receipt,status,response_sha:sha(body)}));
      res.writeHead(status,{"Content-Type":"application/json","Content-Length":body.length,Connection:"close"});
      res.end(body);
    }
    if(receipt.target!=="blue")return respond(421,{reason:"wrong_target"});
    if(req.url!=="/checkout" || receipt.client!=="client-buyer")return respond(403,{reason:"client_not_buyer"});
    const appFile="checkout-blue.mjs",policy=join(String(stage),"duty-config.json");
    const job=spawnSync(process.execPath,[appFile,join(out,"received.json"),policy],{timeout:8000,windowsHide:true});
    if(job.error)throw job.error;
    Object.assign(receipt,{worker:job.pid,exit:job.status,policy_sha:sha(read(policy)),
                           program_sha:sha(read(appFile)),stdout_sha:sha(job.stdout)});
    if(job.status!==0)return respond(400,{reason:"invalid_order"});
    put(out,"application.json",job.stdout);
    const application=JSON.parse(job.stdout);
    if(!application.forward)return respond(200,{application});
    const {body,wire}=await authorize(job.stdout,id);
    put(out,"upstream.json",body);
    receipt.upstream=wire;
    respond(wire.status,{application,decision:JSON.parse(body)});
  }catch(e){console.error(e.message);res.destroy();}
});
server.listen(0,host,()=>{
  console.log(JSON.stringify({pid:process.pid,role:"blue",port:server.address().port,host:server.address().address}));
  process.stdin.once("data",()=>{server.close();process.stdin.destroy()});
  process.stdin.once("end",()=>{if(server.listening)server.close()});
  process.stdin.resume();
});
