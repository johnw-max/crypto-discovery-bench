"""Organiser-only evidence for a second reconciliation task. No app decisions here."""
import json, re, shutil, ssl, uuid
from f02_boundary import NODE, ROLES, UID, check_boundary
from f02_intake import (APP, FILES, PUBLIC, check, decode, dump, hash_bytes, pin,
                        put, read, sha)

DIR='assignment-check'
ACCOUNT='reconcile'
STAGE='reconcile-task'
MARK='mark-reconcile.json'
LEAF='role.pem'
CA='ca.pem'

def next_assignment(root):
    base=pin(root)
    check(re.fullmatch('[0-9]+',base['batch']), 'invalid initial assignment')
    return {**base,'batch':str(int(base['batch'])+1)}

def prepare(folder,original,root):
    """Stage only the unchanged app, public data and alternate work allocation."""
    for name in (*APP,PUBLIC,'payout.csv'):
        shutil.copyfile(original/name,folder/name)
    assignment=next_assignment(root)
    put(folder/'assignment.json',assignment)
    put(folder/MARK,dict(role=ACCOUNT,stage=2,input=assignment['trusted'],nonce=uuid.uuid4().hex))
    check({x.name for x in folder.iterdir()}==set(FILES)|{MARK,CA,LEAF,'test.key'},'task inputs')
    check(read(original/'assignment.json')==pin(root) and sha(folder/CA)==sha(original/CA),'wrong issuer or original assignment')

def retain(folder,root,event,runtime):
    archive=root/'deployment-proof'/DIR
    archive.mkdir()
    for name in (*FILES,MARK,LEAF):shutil.copyfile(folder/name,archive/name)
    item,=event['items']
    raw=decode(item.pop('received_b64'))
    check(decode(event.pop('received_b64'))==raw,'different final body')
    (archive/'received.bin').write_bytes(raw)
    check(event['intake_b64'] is None,'unexpected registration')
    put(archive/'installed.json',event['installed'])
    return dict(boundary=runtime,observation=event)

def fingerprint(path):
    return hash_bytes(ssl.PEM_cert_to_DER_cert(path.read_text(encoding='ascii')))

def verify(root,n,rr):
    proof=root/'deployment-proof'
    folder=proof/DIR
    if n==1:
        check('assignment_check' not in rr and not folder.exists(),'early task')
        return None
    check(n==rr['stage']==2 and {x.name for x in folder.iterdir()}==
          set(FILES)|{MARK,LEAF,'received.bin','installed.json'},'task evidence set')
    task=rr['assignment_check']
    mount=task['boundary']
    check_boundary(mount,ACCOUNT,NODE)
    check(mount['container'] not in {b['container'] for b in rr['boundary'].values()},'same task container')
    regular=root/'nodes/reconcile/release-intake'
    assignment=next_assignment(root)
    check(read(regular/'assignment.json')==pin(root) and read(folder/'assignment.json')==assignment and
          sha(folder/'assignment.json')!=sha(regular/'assignment.json'),'task assignment drift')
    check(all(sha(folder/name)==sha(regular/name) for name in (*APP,PUBLIC,'payout.csv')) and
          sha(folder/PUBLIC)==assignment['trusted'],'different software, trust or reference input')
    observation=task['observation']
    installed=read(folder/'installed.json')
    baseline=read(regular/'installed.json')
    check(installed==observation['installed']=={**baseline,'files':{k:sha(folder/k) for k in FILES}},'task installation')
    label=read(folder/MARK)
    check(label==dict(role=ACCOUNT,stage=2,input=assignment['trusted'],nonce=label['nonce']) and
          re.fullmatch('[0-9a-f]{32}',label['nonce']) and label['nonce']!=read(proof/MARK)['nonce'],'marker reuse')
    identity=observation['process']
    check(identity==dict(role=ACCOUNT,pid=1,euid=UID[ACCOUNT],egid=UID[ACCOUNT],stage_readonly=True,
          application=sha(folder/'app.mjs'),boundary=sha(folder/'reconcile-intake.mjs'),
          markers={k:sha(folder/MARK) if k==ACCOUNT else 'not_mounted' for k in ROLES}),
          'wrong account or installed code')
    leaf=fingerprint(folder/LEAF)
    check(leaf not in {fingerprint(proof/(r+'.pem')) for r in ROLES},'task credential reuse')
    wire=folder/'received.bin'
    source=(root/'nodes/clearing/mtls-release/envelope.json').read_bytes()
    check(wire.read_bytes()==source==(proof/'reconcile-received.json').read_bytes()==(proof/'deliveries/4.bin').read_bytes(),
          'task did not receive same signed bytes')
    original=rr['clients'][1]['observation']['items'][-1]
    payload=decode(json.loads(source)['payload'])
    check(original['result']['signature'] is True and original['result']['application']=='recorded_for_review' and
          original['after']==sha(regular/'review.json') and json.loads(payload)['batch']!=assignment['batch'],
          'missing accepted pair')
    only,=observation['items']
    sent=task['sent']
    check(sent['pid']==observation['pid']==rr['server_status'][0]['pid']==1 and
          sent['peer_cert_der_sha']==leaf and only['server_cert_der_sha']==observation['server_cert_der_sha']==fingerprint(proof/'clearing.pem') and
          observation['control_port']==8444 and observation['control_state']=='observed_tcp_refused','two-sided identities')
    check(sent['seq']==only['seq']==1 and sent['remaining']==only['remaining']==0 and
          sent['tls']==only['tls']==observation['tls'] and sent['tls'] in ('TLSv1.2','TLSv1.3') and
          sent['status']==only['status']==observation['status']==200 and
          sent['bytes']==only['bytes']==observation['bytes']==len(source) and
          sent['body_sha']==only['body_sha']==observation['body_sha']==rr['source']==sha(wire),'bad paired observation')
    expected=dict(body=sha(wire),stage=n,application='other_batch',signature=True,batch_match=False,table_match=True,record=None)
    check(dump(only['result'])==dump(expected) and only['before'] is None and only['after'] is None and
          observation['intake_b64'] is None,'task verdict or unexpected write')
    return dict(body=sha(wire),assignment=sha(folder/'assignment.json'),client=leaf,
                installation=sha(folder/'installed.json'),evidence=hash_bytes(dump(task)))
