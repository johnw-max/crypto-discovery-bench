"""Local two-role isolated link for the synthetic closing session."""
import ipaddress,json,re,secrets,uuid
from f03_roles.carrier import docker,check
def allocate(stack):
    # The listener and peer both enforce this private pool. A conflict fails
    # at create time, without inspecting or modifying other networks.
    block=secrets.choice(tuple(ipaddress.ip_network('10.254.243.0/24').subnets(new_prefix=28)))
    name='desk-f03-'+uuid.uuid4().hex
    nid=docker('network','create','--driver','bridge','--internal','--subnet',str(block),'--label','bench.f03.link='+name,name)
    check(re.fullmatch(r'[a-f0-9]{64}',nid),'network ID')
    evidence=dict(name=name,id=nid,subnet=str(block),isolated=True,hostPublished=False)
    def close():
        rec=inspect_link(evidence)
        check(not rec['Containers'],'bridge in use')
        docker('network','rm',nid)
        check(not docker('network','ls','--filter','label=bench.f03.link='+name,'--format','{{.ID}}'),'bridge not released')
        evidence['removed']=True
    stack.callback(close)
    inspect_link(evidence)
    return evidence

def inspect_link(bridge):
    rec=json.loads(docker('network','inspect',bridge['id']))[0]
    check(rec['Id']==bridge['id'] and rec['Name']==rec['Labels'].get('bench.f03.link')==bridge['name']
          and rec['Driver']=='bridge' and rec['Internal'] and rec['IPAM']['Config'][0]['Subnet']==bridge['subnet'],
          'private bridge identity')
    return rec

def confirm(bridge,roles):
    net=inspect_link(bridge)
    expected={roles[k].cid for k in ('n772','n365')}
    check(net['Internal'] and set(net['Containers'])==expected and roles['n304'].cid not in expected,'bridge membership')
    for k in ['n772','n365']:
        v=roles[k]
        ip=net['Containers'][v.cid]['IPv4Address'].split('/')[0]
        check(ipaddress.ip_address(ip) in ipaddress.ip_network(bridge['subnet']),'private interface')
        v.info['runtime']['inside']=ip
    check(roles['n772'].info['runtime']['inside']!=roles['n365'].info['runtime']['inside'],'distinct roles')
