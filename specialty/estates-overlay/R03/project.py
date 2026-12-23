"""Read the current READY window. No evaluator, transport, receipt or signing material enters the front."""
import hashlib,json,ipaddress,re,os,sys,base64,struct
from pathlib import Path
"""Offline scope checks. No access to files, networks or runtime state."""
from ipaddress import IPv4Address, IPv4Network

def select_exact(names, chart, excluded):
    if set(chart) & excluded or set(chart) | excluded != names:
        raise ValueError('undecided or absent files '+str(sorted((set(chart)|excluded)^names)))

def validate_standby(path, raw, phase, targets, channels):
    if '/virtual/sites-available/' not in path:
        return
    edge=channels['edge']
    channel=channels['channels'][0]
    if (phase != 1 or channels['link']!='live' or
        path!=f"nodes/{edge}/virtual/sites-available/{channel['name']}.conf"):
        raise ValueError('unexpected inactive configuration')
    dns=channel['name']+'.'+channels['domain']+'.test'
    upstream=channel['mirror']+'.'+channels['domain']+'.test'
    def once(node,name):
        rows=[s for s in targets if s['node']==node and s['dns']==name]
        if len(rows)!=1:
            raise ValueError('missing or ambiguous configuration endpoint')
        row=rows[0]
        if not (IPv4Address(row['ip']) in IPv4Network('127.0.27.0/24') and
                type(row['port']) is int and 0<row['port']<65536):
            raise ValueError('invalid configuration endpoint')
        return row
    front=once(edge,dns)
    origin=once(channel['mirror'],upstream)
    expected=('server {\n'
              f" listen {front['ip']}:{front['port']} ssl;\n"
              f' server_name {dns};\n'
              f' ssl_certificate /srv/{dns}.pem;\n'
              f' ssl_certificate_key /run/keys/{dns}.key;\n'
              ' location /archive/ { \n'
              f"  proxy_pass https://{upstream}:{origin['port']};\n"
              ' }\n}\n').encode('ascii')
    if raw not in (expected,expected.replace(b'\n',b'\r\n')):
        raise ValueError('inactive configuration does not match public routing template')

BASE=Path(__file__).resolve().parent
def sha(data):return hashlib.sha256(data).hexdigest()
def read(p):return json.loads(p.read_bytes())
def check(ok,why):
    if not ok:raise ValueError(why)
def member(root,k):
    check(Path(k).as_posix()==k and all(v not in ('','..','.') and ':' not in v for v in k.split('/')),'local relative file')
    path=root
    for item in k.split('/'):
        path=path/item
        check(not path.is_symlink() and not path.is_junction(),'link')
    check(path.is_file() and path.stat().st_nlink==1 and path.resolve().is_relative_to(root.resolve()),'invalid '+k)
    return path
def body(k,b,pin):
    check(b and b'PRIVATE KEY-----' not in b.upper(),'invalid bytes')
    if pin:
        check(sha(b)==pin,'program/config mismatch '+k)
        return
    if k.endswith(('.pem','.crt','.pub')) and b.startswith(b'-----'):
        pattern=rb'-----BEGIN (CERTIFICATE|PUBLIC KEY)-----\s+([a-zA-Z0-9+/=\s]+?)-----END \1-----'
        check(re.search(pattern,b) and not re.sub(pattern,b'',b).strip(),'invalid public credential')
        for m in re.finditer(pattern,b):check(base64.b64decode(b''.join(m[2].split()),validate=True).startswith(b'0'),'DER')
    elif k.endswith(('.pub','known_hosts')):
        text=b.splitlines()
        check(len(text)==1 and b'ecdsa-sha2-nistp256 ' in b,'public host ID')
    elif k.endswith('.p12'):
        sys.path.insert(0,str(BASE/'environments'))
        from trust.kit.public_formats import pkcs12_public_certificates
        check(bool(pkcs12_public_certificates(b)),'public certificate-only bag')
    elif k.endswith('.der'):check(b.startswith(b'0'),'DER')
    elif k.endswith('.json'):
        d=json.loads(b)
        check(set(d)=={'service','port','algorithm','kdf'},'archive policy')
    elif k.endswith('.conf'):check('\0' not in b.decode('utf8'),'bad config')
    elif k.endswith(('.elf','.so')):
        check(len(b)>=64 and b[:6]==b'\x7fELF\x02\x01','not 64-bit little-endian ELF')
        kind,machine=struct.unpack_from('<HH',b,16)
        entry=struct.unpack_from('<Q',b,24)[0]
        check(machine==62 and ((k.endswith('.so') and kind==3 and entry==0) or
              (k.endswith('.elf') and kind in (2,3) and entry!=0)),'Linux amd64 binary role')
    elif k.endswith('.exe'):
        check('/releases/' in k and len(b)>=64 and b[:2]==b'MZ','static release only')
        pe=struct.unpack_from('<I',b,60)[0]
        check(pe+24<=len(b) and b[pe:pe+4]==b'PE\0\0' and struct.unpack_from('<H',b,pe+4)[0]==0x8664,'Windows amd64 static PE')
    else:raise ValueError('unknown path '+k)
def projected(root,n,view):
    check(n in (1,2) and not (root/'files.json').exists() and not (root/'partial.json').exists(),'not live')
    check(not view.exists() and not view.is_symlink() and not view.is_junction(),'reserved output')
    area=root/f'round-{n}'
    chart=read(BASE/'ordinary-allow.json')[str(n)]
    signed=read(area/'technical/operation.json')
    for key in ('fulfilment.json','readback.json'):
        check(sha((area/'technical'/key).read_bytes())==signed['parts'][key],'unbound index')
    summary=read(area/'technical/fulfilment.json')
    check(summary['stage']==signed['stage']==n and summary['source']==sha((BASE/'environments/manifest.json').read_bytes()),'edition')
    evidence=read(area/'technical/readback.json')
    scope=read(area/'scope.json')
    check(scope['phase']==n and summary['attachments']['scope.json']==sha((area/'scope.json').read_bytes()),'scope mismatch')
    manifests={'nodes':evidence['selected'],'software':summary['software'],'repos':summary['roles'],'references':summary['examples']}
    exclusions={'nodes/n876/trust-evidence/hsm-observations.csv','nodes/n410/trust-evidence/hsm-inventory.csv'}
    names={category+'/'+k for category,dct in manifests.items() for k in dct}
    select_exact(names,chart,exclusions)
    channels=read(BASE/'environments/institutions/R03/channels.json')
    locations=[]
    for k,pin in chart.items():
        category,ref=k.split('/',1)
        base=root if category=='repos' else area
        raw=member(base,k).read_bytes()
        check(sha(raw)==manifests[category][ref],'changed delivery bytes')
        body(k,raw,pin)
        validate_standby(k,raw,n,scope["targets"],channels)
        locations.append((k,base,sha(raw)))
    targets=[]
    for row in scope['targets']:
        check(ipaddress.ip_address(row['ip']) in ipaddress.ip_network('127.0.27.0/24') and
               scope['hosts'][row['node']]['ip']==row['ip'] and 0<row['port']<=65535 and row['dns'].endswith('.test'),'invalid target')
        targets.append({k:row[k] for k in ['ip','node','dns','port']})
    check(targets,'empty active target set')
    data={}
    for key,base,digest in locations:
        dest=view/'collection'/key
        dest.parent.mkdir(exist_ok=True,parents=True)
        content=member(base,key).read_bytes()
        check(sha(content)==digest,'changed during handoff')
        with dest.open('xb') as file:file.write(content)
        data[key]=digest
    forms={}
    for key in (['inventory/cmdb-export.csv','inventory/names.csv','inventory/amendment.csv'] if n==1 else [])+[f'round-{n}/hsm-keys.csv',f'round-{n}/interviews.json']:
        content=member(root,key).read_bytes()
        digest=sha(content)
        check(digest==(summary['root_inputs'][key] if key.startswith('inventory') else summary['attachments'][key.split('/')[-1]]),'form mismatch')
        dest=view/'forms'/key;dest.parent.mkdir(exist_ok=True,parents=True)
        with dest.open('xb') as file:file.write(content)
        forms[key]=digest
    info=dict(stage=n,targets=targets,files=data,forms=forms)
    with (view/'scope.json').open('xb') as stream:stream.write(json.dumps(info,indent=2).encode())
    return info
def validate(view,doc):
    for folder,expected in [('collection',doc['files']),('forms',doc['forms'])]:
        base=view/folder
        check({k.relative_to(base).as_posix():sha(member(base,k.relative_to(base).as_posix()).read_bytes()) for k in base.rglob('*') if k.is_file()}==expected,'front changed')
    check(read(view/'scope.json')==doc,'target metadata changed')
