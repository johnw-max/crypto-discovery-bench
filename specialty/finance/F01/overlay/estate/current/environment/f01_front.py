from operations import check,save

class F01VirtualPeer:
 def __init__(self,server,address):
  self.shared=server;self.host=server.host;self.ip=server.ip;self.port=server.port
  self.name=address.split(':')[0];self.role=address;self.der=None
 @property
 def address(self):return self.name+':'+str(self.port)
 @property
 def peer(self):return dict(ip=self.ip,port=self.port,dns=self.name,der=self.der)
 @property
 def target(self):return 'tls://'+self.ip+':'+str(self.port)+'#'+self.name
 @property
 def done(self):return self.shared.done
 def close(self):self.shared.close()

def f01_collision(env,n,root,services):
 from host import request
 from sites import contrast
 import base64,json
 table={}
 matches=[r for r in services if r['address'] in ('a671.test:443','a642.test:443')]
 if n==2:
  check(not matches,'immutable F01 scope includes only R1 shared frontend')
  env.same_socket.close()
  save(root/'shared-front.json',{"round":2,"sampled":False,"whole_listener_retired":False,
       "reason":"F01 baseline did not probe the original two channels in R2; lab listener stopped when scope ended, not business retirement"})
  return [],[]
 check(len(matches)==2 and {m["node"]for m in matches}=={"n635"},"exact F01 identities")
 for item in matches:
  peer=env.live[item['address']]
  k=item['cert']
  check(item['version']=='1.3' and item['group']=='X25519','F01 original service policy')
  peer.der=env.crypto.keys[k]['cert_sha256']
  body=json.dumps({"scope":"synthetic-channel-readback","request_name":peer.name,"stage":n},separators=(',',':')).encode()
  table[peer.name]=dict(chain=(env.work/(k+'.crt')).read_text('ascii'),key=(env.work/(k+'.key')).read_text('ascii'),
     tls13_only=True,curve='X25519',stage=n,body=base64.b64encode(body).decode('ascii'))
 env.same_socket.host.send('sites',alias=env.same_socket.role,mapping=table)
 ordered=[]
 for item in matches:
  peer=env.live[item['address']]
  trust=env.work/env.crypto.keys[item["cert"]]["trust"]
  contents,response=request(peer.peer,'/archive/'+str(n),trust)
  parsed=json.loads(contents)
  check((parsed['request_name'],response['status'],response['tls'],response['der'])==(peer.name,200,'TLSv1.3',peer.der),'wrong exact frontend identity')
  sibling=next(r for r in table if r!=peer.name)
  ordered.append(dict(address=item['address'],node='n635',port=peer.port,peer_sha256=peer.der,
       tls=response['tls'],cipher=response['cipher'],control=contrast(peer.peer,sibling,trust,n,request),wire=response))
 check(len({x['port'] for x in ordered})==1 and len({x['peer_sha256'] for x in ordered})==2,'distinct named frontend certificates')
 save(root/'shared-front.json',dict(round=n,sampled=True,ip=env.same_socket.ip,port=env.same_socket.port,observations=ordered,
      server=env.same_socket.host.send('traffic',alias=env.same_socket.role)))
 return [env.live[x['address']].target for x in matches],ordered


