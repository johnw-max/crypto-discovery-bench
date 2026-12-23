import assert from 'node:assert/strict';
import {generateKeyPairSync,randomBytes,sign,X509Certificate} from 'node:crypto';
import {createServer,request} from 'node:https';
import {isIPv4} from 'node:net';
import {checkServerIdentity} from 'node:tls';
import {sha} from './identity-wire.mjs';

const maxBody=131072;
const path='/v1/archive-receipt';
const alg=Buffer.from('300a06082a8648ce3d040302','hex');
const roleNames=Object.freeze({n379:'n379.f04.test',n381:'n381.f04.test'});

function der(tag,...fields){
  const body=Buffer.concat(fields);
  assert(body.length<65536);
  const len=body.length<128?[body.length]:body.length<256?[0x81,body.length]:
    [0x82,body.length>>8,body.length&255];
  return Buffer.concat([Buffer.from([tag,...len]),body]);
}

const seq=(...fields)=>der(0x30,...fields);
const oid=hex=>der(6,Buffer.from(hex,'hex'));
const UTC=date=>der(0x17,Buffer.from(date.toISOString().slice(2,19).replace(/\D/g,'')+'Z'));
const asPem=cert=>'-----BEGIN CERTIFICATE-----\n'+cert.toString('base64').match(/.{1,64}/g).join('\n')+
  '\n-----END CERTIFICATE-----\n';

// A short-lived, pinned identity exclusively for this local synthetic TLS pair.
export function fixtureIdentity(role){
  assert(roleNames[role]);
  const dns=Buffer.from(roleNames[role]);
  const key=generateKeyPairSync('ec',{namedCurve:'prime256v1'});
  const name=seq(der(0x31,seq(oid('550403'),der(0x0c,dns))));
  const san=seq(oid('551d11'),der(4,seq(der(0x82,dns))));
  const purpose=seq(oid('551d25'),der(4,seq(oid(role==='n381'?'2b06010505070301':'2b06010505070302'))));
  const serial=randomBytes(16);
  serial[0]=0x40|(serial[0]&0x3f);
  const now=Date.now();
  const info=seq(der(0xa0,der(2,Buffer.from([2]))),der(2,serial),alg,name,
    seq(UTC(new Date(now-60000)),UTC(new Date(now+4*60*60*1000))),name,
    key.publicKey.export({type:'spki',format:'der'}),der(0xa3,seq(san,purpose)));
  const pem=asPem(seq(info,alg,der(3,Buffer.from([0]),sign('sha256',info,key.privateKey))));
  return {cert:pem,key:key.privateKey.export({type:'pkcs8',format:'pem'})};
}

export function publicIdentity(cert,role){
  assert(roleNames[role]);
  const x=new X509Certificate(cert);
  assert.equal(x.checkHost(roleNames[role]),roleNames[role]);
  assert(x.verify(x.publicKey),'fixture certificate must verify itself');
  return sha(x.raw);
}

async function body(stream){
  let size=0;
  const chunks=[];
  for await(const chunk of stream){
    size+=chunk.length;
    assert(size<=maxBody,'fixture body exceeds limit');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

function ipv4(address){
  assert(isIPv4(address),'fixture accepts only a pinned literal IPv4 address');
  return address;
}

export async function startArchive({ip,peerIp,identity,peerCert,receive}){
  ipv4(ip);
  ipv4(peerIp);
  const allowed=publicIdentity(peerCert,'n379');
  const own=publicIdentity(identity.cert,'n381');
  let tlsRefused=0;
  let businessRejected=0;
  const accepted=[];
  const server=createServer({...identity,ca:peerCert,requestCert:true,rejectUnauthorized:true,
    minVersion:'TLSv1.3',maxVersion:'TLSv1.3',headersTimeout:5000,requestTimeout:5000,
    handshakeTimeout:5000},async(req,res)=>{
    try{
      const socket=req.socket;
      assert(socket.authorized&&socket.remoteAddress===peerIp);
      const received=sha(socket.getPeerCertificate().raw);
      assert.equal(received,allowed);
      assert(req.method==='POST'&&req.url===path);
      assert.equal(req.headers['content-type'],'application/json');
      const message=await body(req);
      assert.deepEqual(Object.keys(message).sort(),['delivery','stage']);
      assert([1,2].includes(message.stage)&&typeof message.delivery==='string');
      const receipt=await receive(message);
      assert(typeof receipt==='string'&&receipt.length<maxBody/2);
      accepted.push({stage:message.stage,clientCert:received,serverCert:own,protocol:socket.getProtocol(),
        clientAddress:socket.remoteAddress,serverAddress:socket.localAddress,
        delivery:sha(Buffer.from(message.delivery,'base64')),receipt:sha(Buffer.from(receipt,'base64'))});
      res.writeHead(200,{'content-type':'application/json','connection':'close'});
      res.end(JSON.stringify({receipt}));
    }catch{
      businessRejected++;
      if(!res.headersSent)res.writeHead(403,{'content-type':'application/json','connection':'close'});
      res.end('{"error":"fixture_receipt_refused"}');
    }
  });
  server.on('tlsClientError',()=>{tlsRefused++});
  await new Promise((resolve,reject)=>{
    server.once('error',reject);
    server.listen({host:ip,port:0,exclusive:true},resolve);
  });
  return {
    ip,port:server.address().port,own,allowed,
    snapshot(stage){
      return {tlsRefused,businessRejected,accepted:accepted.filter(x=>x.stage===stage)};
    },
    close(){return new Promise((resolve,reject)=>server.close(err=>err?reject(err):resolve()));},
  };
}

export function sendSigned({localIp,archiveIp,port,identity,archiveCert,stage,delivery}){
  ipv4(localIp);
  ipv4(archiveIp);
  assert(Number.isInteger(port)&&port>0&&port<65536&&[1,2].includes(stage));
  assert(typeof delivery==='string'&&delivery.length<maxBody/2);
  const expected=publicIdentity(archiveCert,'n381');
  const supplied=publicIdentity(identity.cert,'n379');
  return new Promise((resolve,reject)=>{
    let peer;
    const out=JSON.stringify({stage,delivery});
    const client=request({host:archiveIp,localAddress:localIp,servername:roleNames.n381,port,path,
      method:'POST',agent:false,...identity,ca:archiveCert,minVersion:'TLSv1.3',maxVersion:'TLSv1.3',
      rejectUnauthorized:true,checkServerIdentity(host,cert){
        return checkServerIdentity(host,cert)||(sha(cert.raw)!==expected?new Error('unexpected fixture peer'):undefined);
      },
      headers:{'content-type':'application/json','content-length':Buffer.byteLength(out),'connection':'close'},
      timeout:5000},async response=>{
      try{
        const data=await body(response);
        assert.equal(response.statusCode,200,'fixture archive did not accept the request');
        assert(peer&&typeof data.receipt==='string');
        resolve({receipt:data.receipt,transport:{...peer,clientCert:supplied,
          delivery:sha(Buffer.from(delivery,'base64')),receipt:sha(Buffer.from(data.receipt,'base64'))}});
      }catch(error){reject(error)}
    });
    client.on('socket',socket=>socket.once('secureConnect',()=>{
      peer={serverCert:sha(socket.getPeerCertificate().raw),protocol:socket.getProtocol(),
        clientAddress:socket.localAddress,serverAddress:socket.remoteAddress};
    }));
    client.on('timeout',()=>client.destroy(new Error('fixture transport timeout')));
    client.on('error',reject);
    client.end(out);
  });
}

export function wrongIdentityFailure(error){
  return typeof error?.code==='string'&&/^(ERR_SSL_|ERR_TLS_|ECONNRESET$|EPIPE$)/.test(error.code);
}
