import { createServer } from 'node:https';
import { readFileSync } from 'node:fs';
import { verify } from 'node:crypto';

const [settingsPath] = process.argv.slice(2);
const settings = JSON.parse(readFileSync(settingsPath));
const { clock, stage, sessionPublicKey, copyPublicKey, registryPath, tlsKey, tlsCert } = settings;
const registry = JSON.parse(readFileSync(registryPath));
const publicKey = path => readFileSync(path);

function envelope(bytes, pub) {
  const { payload, signature } = JSON.parse(bytes);
  const body = Buffer.from(payload, 'base64');
  if (!verify(null, body, pub, Buffer.from(signature, 'base64'))) throw new Error('signature');
  return JSON.parse(body);
}
function respond(response, code, body) {
  response.writeHead(code, {
    'content-type':'application/json; charset=utf-8',
    'cache-control':'no-store',
    'x-content-type-options':'nosniff'
  });
  response.end(JSON.stringify(body));
}
const server = createServer({key:readFileSync(tlsKey), cert:readFileSync(tlsCert), minVersion:'TLSv1.3'}, (request, response) => {
  if (request.method !== 'GET') return respond(response,405,{status:'read_only'});
  const route = /^\/policies\/([A-Z0-9-]{4,60})\/copy$/.exec(request.url);
  if (!route) return respond(response,404,{status:'copy_unavailable'});
  const header = request.headers.authorization;
  if (typeof header !== 'string' || !header.startsWith('Bearer ') || header.length>8192) {
    return respond(response,401,{status:'session_required'});
  }
  let session;
  try {
    session=envelope(Buffer.from(header.slice(7),'base64url'),publicKey(sessionPublicKey));
  } catch {
    return respond(response,401,{status:'session_invalid'});
  }
  if (session.purpose!=='policy-copy-download' || session.audience!=='F04-customer-self-service' ||
      session.stage!==stage || !Number.isSafeInteger(session.expiry) || session.expiry<=clock) {
    return respond(response,401,{status:'session_invalid'});
  }
  const policy=registry.find(row=>row.reference===route[1] && row.owner===session.subject);
  if (!policy) return respond(response,404,{status:'copy_unavailable'});
  let copy;
  try {
    copy=envelope(readFileSync(policy.signedCopy),publicKey(copyPublicKey));
    if (copy.kind!=='customer-download-copy' || copy.reference!==route[1] || copy.version!==policy.version ||
        copy.coverageClass!=='warehouse-property') throw new Error('scope');
  } catch {
    return respond(response,503,{status:'copy_temporarily_unavailable'});
  }
  return respond(response,200,{status:'download_ready',reference:copy.reference,version:copy.version,coverageClass:copy.coverageClass});
});
server.listen({host:'127.0.0.1',port:0,exclusive:true}, () => {
  console.log(JSON.stringify({ready:true,host:'127.0.0.1',port:server.address().port}));
});
process.stdin.on('data',() => {});
process.stdin.on('end',() => server.close());
