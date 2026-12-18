import { request } from 'node:https';
import { createHash, X509Certificate } from 'node:crypto';
const hash=b=>createHash('sha256').update(b).digest('hex');
export async function fetchStatement(peer,stage) {
  if(!/^10\.254\.243\.\d{1,3}$/.test(peer.address)||peer.name!=='dual-close.f03.test'||peer.port!==8443||![1,2].includes(stage))throw Error('outside authorized scope');
  const cert=Buffer.from(peer.leaf,'base64'),pin=hash(new X509Certificate(cert).raw);
  return await new Promise((resolve,reject)=>{
    const path='/close/'+stage;
    const req=request({hostname:peer.address,port:peer.port,servername:peer.name,ca:cert,path,method:'GET',agent:false,
        minVersion:'TLSv1.3',rejectUnauthorized:true,timeout:4000},res=>{
      const der=hash(res.socket.getPeerCertificate().raw),client=res.socket.localAddress,server=res.socket.remoteAddress;
      const protocol=res.socket.getProtocol(),port=res.socket.remotePort;
      if(der!==pin||!res.socket.authorized||server!==peer.address||port!==peer.port){req.destroy(Error('unexpected endpoint'));return;}
      const pieces=[];
      res.on('data',b=>pieces.push(b));
      res.on('error',reject);
      res.on('end',()=>{
        const bytes=Buffer.concat(pieces);
        try {resolve({record:res.statusCode===200?JSON.parse(bytes):null,wire:{client,server,port,protocol,path,digest:hash(bytes),status:res.statusCode,size:bytes.length},der});}
        catch(e){reject(e);}
      });
    });
    req.on('timeout',()=>req.destroy(Error('timed out reading local statement')));
    req.on('error',reject);
    req.end();
  });
}
