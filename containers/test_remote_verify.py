"""Offline contract tests, not a live scan or a product acceptance test."""
import base64, copy, json, pathlib, tempfile, unittest
from unittest.mock import MagicMock, patch
import remote_verify as v
class StaticTests(unittest.TestCase):
    def test_exact_source_digest_and_missing_role(self):
        raw=b"public synthetic code"; digest=v.sha(raw)
        f={"path":"apps/example/source.py","sha256":digest,"data":base64.b64encode(raw).decode()}
        with tempfile.TemporaryDirectory() as d:
            p=pathlib.Path(d)
            estate={"case":"C02","nodes":{"publisher":{"rounds":[{"files":[f]},None]}}}
            (p/"estate.json").write_text(json.dumps(estate),encoding="utf8")
            (p/"bindings.json").write_text(json.dumps({"estate.json":v.sha((p/"estate.json").read_bytes())}),encoding="utf8")
            manifest={"status":"planned-not-observed","case":"C02","preparedBindingsSHA256":v.sha((p/"bindings.json").read_bytes()),
                "rounds":[{"stage":1,"nodes":[{"role":"publisher","files":[{"path":"/work/estate/1/files/apps/example/source.py",
                     "sha256":digest,"artifactRef":"estate.json#/nodes/publisher/rounds/0/files/0"}]}]},{"stage":2,"nodes":[]}]}
            self.assertTrue(v.static(manifest,p)["pass"])
            wrong=copy.deepcopy(manifest);wrong["rounds"][0]["nodes"][0]["files"][0]["sha256"]="0"*64
            self.assertFalse(v.static(wrong,p)["pass"])
            wrong=copy.deepcopy(manifest);wrong["rounds"][0]["nodes"]=[]
            with self.assertRaises(ValueError):v.static(wrong,p)
            wrong=copy.deepcopy(manifest);wrong["rounds"][0]["nodes"][0]["files"][0]["path"]="/tmp/harness"
            with self.assertRaises(ValueError):v.static(wrong,p)
class LiveTests(unittest.TestCase):
    def test_empty_network_only_is_not_a_pass(self):
        scope={"status":"ready-local-checkpoint","stage":1,"nodes":[],"network":[]}
        result=v.live(scope)
        self.assertFalse(result["pass"])
        self.assertEqual(result["status"],"no-observations")
        self.assertEqual(result["authorizedHostCollection"],"not-requested")
    def test_ssh_only_receipt_can_pass(self):
        with tempfile.TemporaryDirectory() as d:
            key=pathlib.Path(d)/"operator-key";key.touch()
            path="/work/estate/1/files/example.txt";digest="a"*64
            scope={"status":"ready-local-checkpoint","stage":1,"network":[],"nodes":[{"role":"publisher","address":"10.16.0.2",
                "ssh":{"account":"fixture","port":2222,"hostKeyPublic":"ssh-ed25519 YWJj","hostKeyFingerprint":"SHA256:test"},
                "files":[{"path":path,"sha256":digest}]}]}
            output=MagicMock(returncode=0,stdout=f"Linux x86_64\n65532\n{digest}  {path}\n")
            with patch.object(v.shutil,"which",return_value="ssh"),patch.object(v.subprocess,"run",return_value=output):
                self.assertTrue(v.live(scope,key)["pass"])
    def test_fingerprint_failure_preserved(self):
        measured=b"example public certificate"
        tls=MagicMock();tls.getpeercert.return_value=measured;tls.version.return_value="TLSv1.3";tls.cipher.return_value=("TEST",)
        ctx=MagicMock();ctx.wrap_socket.return_value.__enter__.return_value=tls
        sock=MagicMock()
        manifest={"status":"ready-local-checkpoint","stage":1,"nodes":[],"network":[
            {"role":"publisher","address":"10.16.0.2","port":8441,"sni":"publisher","runtimeLeafSHA256":v.sha(measured)}]}
        with patch.object(v.ssl,"SSLContext",return_value=ctx),patch.object(v.socket,"create_connection",return_value=sock):
            self.assertTrue(v.live(manifest)["pass"])
            manifest["network"][0]["runtimeLeafSHA256"]="0"*64
            result=v.live(manifest)
            self.assertFalse(result["pass"]);self.assertEqual(result["tls"][0]["leafSHA256"],v.sha(measured))
            manifest["network"][0]["runtimeLeafSHA256"]=None
            self.assertFalse(v.live(manifest)["pass"])
            manifest["network"][0]["port"]=2222
            with self.assertRaises(ValueError):v.live(manifest)
        manifest["status"]="closed-checkpoint"
        with self.assertRaises(ValueError):v.live(manifest)
if __name__=="__main__":unittest.main()
