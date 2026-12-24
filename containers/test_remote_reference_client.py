import io,tempfile,json,hashlib,pathlib,unittest
from unittest.mock import patch
import remote_reference_client as r
class GenericClient(unittest.TestCase):
 def setUp(self):
  self.root=tempfile.TemporaryDirectory();self.addCleanup(self.root.cleanup)
  self.path=pathlib.Path(self.root.name)/'scope.json'
  self.net='fixture-0123456789abcdef'
  self.path.write_text(json.dumps(dict(schema=1,status='ready-local-checkpoint',networkName=self.net,case='C02')))
  self.digest=hashlib.sha256(self.path.read_bytes()).hexdigest()
 def test_scope_hash(self):
  with patch.object(r,'actual_identity'),self.assertRaisesRegex(ValueError,'pin differs'):r.reference(self.path,'0'*64,self.net)
 def test_network_identity(self):
  with patch.object(r,'actual_identity'),self.assertRaisesRegex(ValueError,'dedicated network'):r.reference(self.path,self.digest,'fixture-abcdefabcdefabcd')
 def test_network_only(self):
  with patch.object(r,'actual_identity'),patch.object(r.remote_verify,'live',return_value={'pass':True}) as m:
   self.assertTrue(r.reference(self.path,self.digest,self.net)['pass']);self.assertEqual(len(m.call_args.args),1)
 def test_key_wrong_format_fails(self):
  with patch.object(r,'actual_identity'),patch.object(r.remote_verify,'live') as m:
   with self.assertRaises(ValueError):r.reference(self.path,self.digest,self.net,io.BytesIO(b'not a key'))
   m.assert_not_called()
 def test_key_tempfile_removed(self):
  data=b'-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic-only-mock\n-----END OPENSSH PRIVATE KEY-----\n'
  observed=[]
  def live(scope,p):
   self.assertEqual(p.read_bytes(),data);observed.append(p);return {'pass':True}
  with patch.object(r,'actual_identity'),patch.object(r.remote_verify,'live',side_effect=live):
   self.assertTrue(r.reference(self.path,self.digest,self.net,io.BytesIO(data))['pass'])
  self.assertFalse(observed[0].exists())
 def test_actual_identity_missing_group_rejected(self):
  import types,sys
  account=types.SimpleNamespace(pw_name='fixture-scanner',pw_gid=1001)
  pwd=types.SimpleNamespace(getpwuid=lambda _:account)
  def missing(_):raise KeyError()
  grp=types.SimpleNamespace(getgrgid=missing)
  with patch.dict(sys.modules,{'pwd':pwd,'grp':grp}),patch.object(r.os,'getuid',return_value=65532,create=True),patch.object(r.os,'getgid',return_value=65532,create=True):
   with self.assertRaisesRegex(ValueError,'local account is missing'):r.actual_identity()
 def test_actual_identity_wrong_primary_gid_rejected(self):
  import types,sys
  pwd=types.SimpleNamespace(getpwuid=lambda _:types.SimpleNamespace(pw_name='fixture-scanner',pw_gid=1001))
  grp=types.SimpleNamespace(getgrgid=lambda _:types.SimpleNamespace(gr_name='fixture-scanner'))
  with patch.dict(sys.modules,{'pwd':pwd,'grp':grp}),patch.object(r.os,'getuid',return_value=65532,create=True),patch.object(r.os,'getgid',return_value=65532,create=True):
   with self.assertRaisesRegex(ValueError,'identity differs'):r.actual_identity()
 def test_actual_identity_explicit_group_passes(self):
  import types,sys
  pwd=types.SimpleNamespace(getpwuid=lambda _:types.SimpleNamespace(pw_name='fixture-scanner',pw_gid=65532))
  grp=types.SimpleNamespace(getgrgid=lambda _:types.SimpleNamespace(gr_name='fixture-scanner'))
  with patch.dict(sys.modules,{'pwd':pwd,'grp':grp}),patch.object(r.os,'getuid',return_value=65532,create=True),patch.object(r.os,'getgid',return_value=65532,create=True):
   r.actual_identity()
if __name__=='__main__':unittest.main()
