import assert from 'node:assert/strict';
import {isIP} from 'node:net';

function range(cidr){
  const [ip,bits,...extra]=cidr.split('/');
  assert.equal(extra.length,0,'unexpected IPAM subnet format');
  if(isIP(ip)===6){
    assert(/^\d{1,3}$/.test(bits)&&Number(bits)<=128,'invalid IPv6 IPAM prefix');
    return null;
  }
  assert(isIP(ip)===4&&/^\d{1,2}$/.test(bits)&&Number(bits)<=32,'invalid IPv4 IPAM prefix');
  const size=2**(32-Number(bits));
  const numeric=ip.split('.').reduce((a,b)=>a*256+Number(b),0);
  const first=Math.floor(numeric/size)*size;
  return {first,last:first+size-1};
}

export function contains(subnet,ip){
  assert(isIP(ip)===4,'expected a fixture IPv4 address');
  const candidate=range(subnet);
  const address=range(ip+'/32').first;
  return address>=candidate.first&&address<=candidate.last;
}
