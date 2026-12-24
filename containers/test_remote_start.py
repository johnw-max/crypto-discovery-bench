import argparse,io,json,pathlib,tarfile,tempfile,unittest,re,subprocess
from unittest.mock import patch
import remote_start as r
required=['bindings.json','plan.json','estate.json','role.tar','receiver.tar','round-1.json','round-2.json']
def archive(names):
    data=io.BytesIO()
    with tarfile.open(fileobj=data,mode='w') as t:
        for n in names:
            m=tarfile.TarInfo(n);m.size=3;t.addfile(m,io.BytesIO(b'abc'))
    data.seek(0);return data
class TestRemoteStart(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup);self.root=pathlib.Path(self.temp.name)
    def test_documented_container_cli_imports(self):
        # Execute the actual entry with launcher flags (no Docker call).
        out=subprocess.check_output(r.run_py(r.HERE/'containers.py','--help'),text=True)
        self.assertIn('verify',out);self.assertIn('run',out)
    def test_all_released_case_registry(self):
        import containers
        actual={p.name for p in (r.REPO/'environments/institutions').iterdir() if (p/'flow.json').is_file()}
        self.assertEqual(set(containers.VALID),actual);self.assertEqual(len(actual),32)
        self.assertTrue(all(r.CASE.fullmatch(x) for x in actual))
    def cleanup(self,status='FIXTURE_SESSION_CLOSED'):
        vol='fixture-preparation-'+'a'*32
        path=self.root/'session.json';path.write_text(json.dumps(dict(context='local',status=status,preparation_volume=vol)))
        a=argparse.Namespace(context='local',session=path,execute=False)
        return a,dict(Name=vol,Labels={r.LABEL:vol})
    def test_cleanup_preflight_does_not_remove(self):
        a,v=self.cleanup()
        with patch.object(r,'local_engine'),patch.object(r,'inspect',return_value=v),patch.object(r.subprocess,'check_output',return_value=b''),patch.object(r,'execute') as cmd:
            self.assertEqual(r.cleanup_preparation(a),0);cmd.assert_not_called()
    def test_cleanup_refuses_active_session(self):
        a,v=self.cleanup('FIXTURE_SESSION_STARTED')
        with patch.object(r,'local_engine'),self.assertRaisesRegex(ValueError,'close the owning'):r.cleanup_preparation(a)
    def test_cleanup_refuses_foreign_volume(self):
        a,v=self.cleanup();v['Labels']={}
        with patch.object(r,'local_engine'),patch.object(r,'inspect',return_value=v),self.assertRaisesRegex(ValueError,'ownership differs'):r.cleanup_preparation(a)
    def test_cleanup_refuses_volume_in_use(self):
        a,v=self.cleanup()
        with patch.object(r,'local_engine'),patch.object(r,'inspect',return_value=v),patch.object(r.subprocess,'check_output',return_value=b'container'),self.assertRaisesRegex(ValueError,'volume still used'):r.cleanup_preparation(a)
    def test_preparation_labels_and_optional_resource_limit(self):
        vol='fixture-preparation-'+'a'*32
        a=r.preparation_container_args(vol,'sha256:'+'b'*64,'P01','amd64','c'*64)
        self.assertIn(vol+'-prepare',a);self.assertIn(r.LABEL+'='+vol,a)
        self.assertIn('none',a);self.assertIn('--pull=never',a);self.assertNotIn('--memory',a)
        b=r.preparation_container_args(vol,'image','P01','amd64','c'*64,1536)
        self.assertEqual(b[b.index('--memory')+1],'1536m');self.assertEqual(b[b.index('--memory-swap')+1],'1536m')
        e=r.prepared_export_args(vol,'image');self.assertIn(vol+'-export',e);self.assertIn('type=volume,source='+vol+',target=/work,readonly',e)
        with self.assertRaises(ValueError):r.preparation_container_args(vol,'image','P01','amd64','c'*64,0)
        with self.assertRaises(ValueError):r.prepared_export_args('unknown-volume','image')
    def test_reference_monitored_session_identity(self):
        p,_=self.scope()
        a=argparse.Namespace(scope=p,out=self.root/'result.json',context='local',image='ref',image_id=None,ssh_key=None)
        def fake(cmd,**kw):
            label=cmd[cmd.index('--label')+1];name=cmd[cmd.index('--name')+1]
            self.assertEqual(label,'org.crypto-discovery-bench.reference-client='+name)
            kw['stdout'].write(b'{}');return subprocess.CompletedProcess(cmd,0)
        with patch.object(r,'local_engine',return_value='amd64'),patch.object(r,'local_image',return_value={'Id':'id'}),patch.object(r,'current_scope',return_value=({'networkName':'fixture-0123456789abcdef'},'a'*64)),patch.object(r.subprocess,'run',side_effect=fake):
            self.assertEqual(r.reference(a),0)
        metadata=json.loads((self.root/'result.json.session.json').read_bytes())
        self.assertEqual(metadata['status'],'COMPLETE');self.assertEqual(metadata['ownership_label'],'org.crypto-discovery-bench.reference-client='+metadata['container'])
    def test_prepared_copy(self):
        result=r.secure_prepared_copy(archive(required),self.root/'prepared')
        self.assertEqual(result,sorted(required));self.assertEqual((self.root/'prepared/plan.json').read_bytes(),b'abc')
    def test_path_escape(self):
        for i,n in enumerate(('../escape.json','/absolute.json','folder/escape.json','C:\\escape.json')):
            with self.assertRaisesRegex(ValueError,'unsafe'):r.secure_prepared_copy(archive(required+[n]),self.root/str(i))
        self.assertFalse((self.root/'escape.json').exists())
    def test_duplicate(self):
        with self.assertRaisesRegex(ValueError,'duplicate'):r.secure_prepared_copy(archive(required+['plan.json']),self.root/'a')
    def test_missing(self):
        with self.assertRaisesRegex(ValueError,'incomplete'):r.secure_prepared_copy(archive(required[:-1]),self.root/'a')
    def test_link(self):
        data=io.BytesIO()
        with tarfile.open(fileobj=data,mode='w') as t:
            m=tarfile.TarInfo('symlink.json');m.type=tarfile.SYMTYPE;m.linkname='../x';t.addfile(m)
        data.seek(0)
        with self.assertRaisesRegex(ValueError,'unsafe'):r.secure_prepared_copy(data,self.root/'a')
    def scope(self,status='ready-local-checkpoint',address='10.10.0.2'):
        net='fixture-0123456789abcdef';p=self.root/'scope-round-1.json';s=dict(schema=1,case='C02',stage=1,status=status,networkName=net,nodes=[dict(role='publisher',address=address)],network=[])
        p.write_text(json.dumps(s));digest=r.sha(p.read_bytes())
        target=self.root/'target-round-1.json'
        target.write_text(json.dumps(dict(case='C02',stage=1,status=status,networkName=net,authorization={'active':status=='ready-local-checkpoint'},referenceScopeSHA256=digest)))
        (self.root/'receipt.json').write_text(json.dumps(dict(case='C02',status='running',checkpoint={'stage':1,'status':'ready','scopeManifest':p.name,'scopeManifestSHA256':digest},scopeManifests=[{'stage':1,'status':'open','targetManifest':target.name,'targetManifestSHA256':r.sha(target.read_bytes())}])))
        v=dict(Name=net,Internal=True,Driver='bridge',Labels={'org.fixture.linux-run':net},Containers={'x':dict(Name=net+'-publisher',IPv4Address='10.10.0.2/24')})
        return p,v
    def test_scope_live(self):
        p,v=self.scope()
        with patch.object(r,'inspect',return_value=v):self.assertEqual(r.current_scope(None,p)[0]['case'],'C02')
    def test_historical_or_wrong_round_scope_is_not_authorized(self):
        p,v=self.scope()
        snapshot=self.root/'scope-round-1.ready.json';snapshot.write_bytes(p.read_bytes())
        with patch.object(r,'inspect',return_value=v),self.assertRaisesRegex(ValueError,'canonical current'):
            r.current_scope(None,snapshot)
        receipt=self.root/'receipt.json';j=json.loads(receipt.read_bytes());j['checkpoint']['stage']=2;receipt.write_text(json.dumps(j))
        with patch.object(r,'inspect',return_value=v),self.assertRaisesRegex(ValueError,'current ready checkpoint'):
            r.current_scope(None,p)
    def test_scope_closed(self):
        p,v=self.scope('closed')
        with patch.object(r,'inspect',return_value=v),self.assertRaisesRegex(ValueError,'current ready'):r.current_scope(None,p)
    def test_scope_addr_mismatch(self):
        p,v=self.scope(address='10.10.0.3')
        with patch.object(r,'inspect',return_value=v),self.assertRaisesRegex(ValueError,'address differs'):r.current_scope(None,p)
    def test_scope_foreign_network(self):
        p,v=self.scope();v['Labels']={}
        with patch.object(r,'inspect',return_value=v),self.assertRaisesRegex(ValueError,'wrong dedicated'):r.current_scope(None,p)
    def plan_args(self):
        k=self.root/'operator.pub';k.write_bytes(b'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample synthetic\n')
        return argparse.Namespace(case='P01',profile='ssh',context='local',out=self.root/'out',prep_image='crypto-bench-linux:local',prep_image_id=None,access_base='fixture-access-base:local',access_base_id=None,public_key=k,access_role=[],subnet=None,allow_amd64_emulation=False)
    def test_simplest_plan(self):
        a=self.plan_args()
        with patch.object(r,'manifest',return_value='a'*64),patch.object(r,'local_engine',return_value='amd64'),patch.object(r,'local_image',side_effect=[{'Id':'sha256:'+'b'*64},{'Id':'sha256:'+'c'*64}]):
            p=r.start_plan(a)
        self.assertEqual(p['preparation_image_id'],'sha256:'+'b'*64)
        self.assertEqual(p['subnet'],'engine-assigned dedicated bridge');self.assertFalse(a.out.exists())
    def test_private_key_refused(self):
        a=self.plan_args();a.public_key.write_bytes(b'-----BEGIN OPENSSH PRIVATE KEY-----')
        with patch.object(r,'manifest',return_value='a'*64),patch.object(r,'local_engine',return_value='amd64'),patch.object(r,'local_image',return_value={'Id':'x'}),self.assertRaisesRegex(ValueError,'public key required'):r.start_plan(a)
    def test_arm_emulation_is_explicit(self):
        a=self.plan_args()
        with patch.object(r,'manifest',return_value='a'*64),patch.object(r,'local_engine',return_value='arm64'),patch.object(r,'local_image',return_value={'Id':'x'}),self.assertRaisesRegex(ValueError,'explicit opt-in'):r.start_plan(a)
    def test_network_only_no_ssh_base(self):
        a=self.plan_args();a.profile='network';a.public_key=None
        with patch.object(r,'manifest',return_value='a'*64),patch.object(r,'local_engine',return_value='amd64'),patch.object(r,'local_image',return_value={'Id':'x'}) as im:
            state=r.start_plan(a)
        self.assertIsNone(state['access_base_id']);self.assertEqual(im.call_count,1)
if __name__=='__main__':unittest.main()
