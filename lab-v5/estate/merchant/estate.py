"""Fixed local estate. No target argument. The collector only sees fixtures created here."""
from toolchain import HERE, save, sha, get, shell, require, digest
import csv, ssl, json, socket, threading, contextlib, shutil, time, os
from pathlib import Path
from sources.policy import assess

LOOP='127.0.0.1'
# Logical node, request name, primary system, leaf type.
NODES=[
 ('metro','metro',1,'rsa'),('coast','coast',1,'ec'),
 ('blue','checkout',2,'rsa'),('green','checkout',2,'ec'),
 ('transfer','transfer',17,'rsa'),('desk','desk',16,'ec'),
 ('receipt','receipt',10,'rsa'),('relay','relay',11,'ec')]
def table(path,cols,rows):
    with path.open('w',encoding='utf8',newline='') as f:
        w=csv.writer(f,lineterminator='\n');w.writerow(cols);w.writerows(rows)

class Estate:
    def __init__(self,root,report,pc,openssl,env):
        self.root=root;self.report=report;self.pc=pc;self.ssl=openssl;self.env=env
        self.secret=root/'private';self.secret.mkdir()
        self.nodes=root/'nodes';self.live={};self.meta=[];self.receipts=[];self.hashes={}
        self.config=self.secret/'openssl.cnf'
        self.config.write_text('[req]\ndistinguished_name=dn\n[dn]\n','ascii')
        self.env['OPENSSL_CONF']=str(self.config)
    def openssl(self,*args):
        return shell([self.ssl,*args],self.secret,self.env).stdout
    def cert(self,key,cn,kind):
        self.openssl('genpkey','-algorithm','RSA' if kind=='rsa' else 'EC','-pkeyopt','rsa_keygen_bits:2048' if kind=='rsa' else 'ec_paramgen_curve:P-256','-out',key+'.key')
        self.openssl('req','-new','-key',key+'.key','-subj','/CN='+cn,'-out',key+'.csr')
        (self.secret/'leaf.ext').write_text('basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:'+cn+'\n','ascii')
        self.openssl('x509','-req','-in',key+'.csr','-CA','authority.crt','-CAkey','authority.key','-CAcreateserial','-days','3','-sha256','-extfile','leaf.ext','-out',key+'.crt')
        self.hashes[key]=digest(self.openssl('x509','-in',key+'.crt','-outform','DER'))
    def context(self,key):
        return self.secret/(key+'.crt'),self.secret/(key+'.key'),771,-1,None
    def at(self,host):
        dest=self.nodes/host/'installed';dest.mkdir(exist_ok=True,parents=True)
        return dest
    def authority(self):
        self.openssl('req','-x509','-newkey','rsa:2048','-nodes','-keyout','authority.key','-out','authority.crt','-days','4','-sha256','-subj','/CN=Exercise Issuing Authority','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign')
    def start(self):
        self.authority()
        for host,label,_,kind in NODES:
            cn=label+'.test';self.cert(host,cn,kind)
            shutil.copyfile(self.secret/(host+'.crt'),self.at(host)/'public.pem')
            self.live[host]=self.pool.reserve(host,host,cn,self.context(host))
        self.issuer=digest(self.openssl('x509','-in','authority.crt','-outform','DER'))
        shutil.copyfile(self.secret/'authority.crt',self.at('spare')/'issuer.pem')
        port=self.live['receipt'].port
        d=self.at('relay')/'nginx';d.mkdir()
        (d/'nginx.conf').write_text('events {}\nhttp {\n server {\n  listen '+self.live['relay'].ip+':'+str(self.live['relay'].port)+' ssl;\n  server_name relay.test;\n  ssl_protocols TLSv1.2 TLSv1.3;\n  location /ack { proxy_pass https://receipt.test:'+str(port)+'; }\n }\n}\n','ascii')
        shutil.copyfile(HERE/'sources/bridge.toml',self.at('bridge')/'bridge.toml')
        shutil.copyfile(HERE/'sources/token.ini',self.at('token')/'token.ini')
        self.exercise()
    def exercise(self):
        # Independently generated data-signing material. No service or customer keys.
        events=[]
        self.openssl('genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048','-out','merchant.key')
        self.openssl('genpkey','-algorithm','EC','-pkeyopt','ec_paramgen_curve:P-256','-out','wallet.key')
        for who,ref in [('merchant','552'),('wallet','482')]:
            body={'batch':'1206','reference':ref,'profile':who,'mode':'exercise'}
            raw=json.dumps(body,sort_keys=True).encode()
            (self.secret/'message').write_bytes(raw)
            self.openssl('pkey','-in',who+'.key','-pubout','-out',who+'.pub')
            self.openssl('dgst','-sha256','-sign',who+'.key','-out',who+'.sig','message')
            ok=b'Verified OK' in self.openssl('dgst','-sha256','-verify',who+'.pub','-signature',who+'.sig','message')
            require(ok,'exercise receipt signature failed')
            event={**body,'verified':ok,'body_sha256':digest(raw),'signature_sha256':sha(self.secret/(who+'.sig'))}
            events.append(event)
        required=[('merchant','552'),('wallet','482')]
        self.signer=digest(self.openssl('pkey','-in','merchant.key','-pubout','-outform','DER'))
        (self.at('receipt')/'merchant.pub.pem').write_bytes((self.secret/'merchant.pub').read_bytes())
        save(self.report/'business-check.json',dict(receipts=events,first=assess('1206',required,events[:1]),repeat=assess('1206',required,events[:1]*2),second=assess('1206',required,events),observation='local business control only, not payment or a product result'))
    def register(self):
        cols=['Name','Owner','Business functions','Hosts','Endpoints','Repositories','Critical','Internet-facing','HSM devices']
        rows=[]
        for i,entry in enumerate(get(HERE/'inputs/estate.json'),1):
            eps=[label+'.test:'+str(self.live[role].port) for role,label,system,_ in NODES if system==i]
            if i==16:eps=['desk.test:8443']
            rows.append([entry['name'],'Duty '+str(i),entry['purpose'],entry['nodes'],';'.join(eps),entry['repository'],entry['essential'],entry['external'],''])
        table(self.report/'systems.csv',cols,rows)
        table(self.report/'names.csv',['name','address'],sorted(set((s.name,s.ip) for s in self.live.values())))
        table(self.report/'locations.csv',['Name','Hosts','Endpoints'],[['Merchant Service Desk','desk-old;desk','desk.test:'+str(self.live['desk'].port)]])
        table(self.report/'hardware.csv',['Device','Key ID','Algorithm','Key length','Use','Caller hosts','Public key fingerprint'],[['module01','tk-live-04','AES',256,'Encryption','token',''],['module02','ack-legacy','RSA',2048,'Signature','receipt',self.signer]])
        save(self.report/'startup.json',dict(issuer=self.issuer,merchant_spki_sha256=self.signer,instances=[dict(role=h,port=s.port,name=s.name,cert=self.hashes[h],binding=s.ip) for h,s in self.live.items()],hsm='declaration only',simulated_nodes='named folders on a single host'))
    def switch(self):
        self.live['green'].activate(self.context('blue'))
        shutil.copyfile(self.secret/'blue.crt',self.at('green')/'public.pem')
        shutil.copyfile(self.secret/'transfer.crt',self.at('review')/'reference.pem')
        self.live['coast'].close()
    def stop(self):
        for server in self.live.values():server.close()
        save(self.report/'stopped.json',dict(all_closed=all(s.done for s in self.live.values()),server_handshakes={h:len(s.calls) for h,s in self.live.items()}))

