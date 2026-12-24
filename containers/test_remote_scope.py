"""Small schema/negative tests; actual Docker launch receipts are separate."""
import unittest, tempfile, pathlib, json
import remote_scope as s
D="a"*64
def make():
    plan={"case":"C02","arch":"amd64","rounds":[{"profiles":[{"role":"publisher","sourceLeaf":D}]},{"profiles":[]}]}
    nodes={"nodes":{"publisher":{"sourceNode":"sender","rounds":[
        {"files":[{"path":"apps/source/file.py","sha256":D,"data":"DO NOT EMIT"}],
         "repositories":["source"],"endpoints":[{"dns":"publisher.test","port":8501,"sourceLeaf":D}]},
        {"files":[],"endpoints":[]}]},
        "receiver":{"sourceNode":"receiver","rounds":[None,{"files":[],"endpoints":[]}]}},
        "omittedNodes":[],"unmaterialized":[]}
    return plan,nodes
class ScopeTests(unittest.TestCase):
    def test_planned_scope_and_boundaries(self):
        p,n=make();r=s.expected(p,n)
        self.assertEqual(r["status"],"planned-not-observed")
        a,b=r["rounds"];self.assertEqual(len(a["nodes"]),1);self.assertEqual(len(b["nodes"]),2)
        self.assertEqual(a["nodes"][0]["files"],[{"path":"/work/estate/1/files/apps/source/file.py","sha256":D,"artifactRef":"estate.json#/nodes/publisher/rounds/0/files/0"}])
        self.assertEqual(a["nodes"][0]["repositories"],["/work/estate/1/files/apps/source"])
        self.assertIsNone(b["nodes"][0]["fileRoot"])
        self.assertNotIn("DO NOT EMIT",str(r))
        self.assertEqual(sorted(x["port"] for x in a["network"]),[8441,8501])
    def test_harness_and_duplicate_endpoint_rejected(self):
        p,n=make();n["nodes"]["publisher"]["rounds"][0]["endpoints"][0]["port"]=2222
        with self.assertRaises(ValueError):s.expected(p,n)
        p,n=make();a=n["nodes"]["publisher"]["rounds"][0]["endpoints"];a.append(a[0])
        with self.assertRaises(ValueError):s.expected(p,n)
    def test_interrupted_access_is_not_advertised_ready(self):
        with tempfile.TemporaryDirectory() as folder:
            f=pathlib.Path(folder)/"scope-round-1.json"
            f.write_text(json.dumps({"status":"ready-local-checkpoint","nodes":[{"role":"publisher","ssh":{"status":"ready"}}]}))
            receipt={"scopeManifests":[{"stage":1,"status":"open"}]}
            s.close_checkpoint(f,receipt,1,{"publisher":"container stopped"})
            actual=json.loads(f.read_text())
            self.assertEqual(actual["status"],"interrupted-checkpoint")
            self.assertEqual(actual["nodes"][0]["ssh"]["status"],"closure-unverified")
            self.assertEqual(receipt["scopeManifests"][0]["status"],"interrupted")
    def test_default_engine_scope_reads_actual_addresses_and_leaves(self):
        p,n=make(); runtime="b"*64; state={"prefix":"scope-test"}
        evidence={"preparedBindingsSHA256":D,"estate":{"rounds":[{"nodes":[{"role":"publisher","sourceNodeObserved":True,
            "files":[{"path":"apps/source/file.py","sha256":D}],"manifestSHA256":D,
            "verifiedServices":[{"port":8501,"sni":"publisher.test","leafSHA256":runtime}]}]}]},
            "handoff":{"rounds":[{"certificates":{"publisher":{"leafSHA256":runtime}}}]}}
        class InspectOnlyEngine:
            def info(self,kind,name):
                self.names=getattr(self,"names",[])+[name]
                return {"Config":{"Labels":{s.lab.LABEL:"scope-test"}},"NetworkSettings":{"Networks":{"scope-test":{"IPAddress":"172.26.0.3"}}}}
        engine=InspectOnlyEngine()
        scope=s.observed(p,n,None,None,evidence,engine,state,1,{})
        self.assertEqual(scope["nodes"][0]["address"],"172.26.0.3")
        self.assertEqual(set(engine.names),{"scope-test-publisher"})
        self.assertEqual({x["runtimeLeafSHA256"] for x in scope["network"]},{runtime})
        self.assertEqual({x["observation"] for x in scope["network"]},{"verified-runtime"})
        self.assertIsNone(scope["nodes"][0]["ssh"])
    def test_graph_file_vs_tls(self):
        p,n=make();g={"nodes":[{"mode":"file","role":"node-01","host":"file","id":"file"},
            {"mode":"tls","role":"node-02","host":"tls","id":"tls","dns":"tls.test"}],
            "rounds":[{"records":{"tls":{"observedLeafSHA256":D}}} for _ in range(2)]}
        for stage,a in enumerate(s.expected(p,n,graph=g)["rounds"],1):
            self.assertIn(8700+stage,[x["port"] for x in a["network"]]);self.assertFalse(any(x["role"]=="node-01" for x in a["network"]))
    def test_connection_target_excludes_expected_evidence(self):
        scope=self.live_scope_for_target()
        target=s.target_manifest(scope,"b"*64)
        self.assertEqual(target["referenceScopeSHA256"],"b"*64)
        host=target["nodes"][0]
        self.assertEqual(host["readRoots"],["/work/estate/1/files"])
        self.assertEqual(host["repositories"],["/work/estate/1/files/apps/source"])
        self.assertEqual(host["ssh"]["account"],"fixture");self.assertEqual(host["ssh"]["port"],2222)
        self.assertEqual(target["network"],[{"role":"publisher","address":"172.26.0.3","port":8443,"sni":"fixture.test"}])
        self.assertNotIn(scope["nodes"][0]["files"][0]["sha256"],json.dumps(target))
        self.assertNotIn(scope["network"][0]["runtimeLeafSHA256"],json.dumps(target))
        self.assertNotIn("artifactRef",json.dumps(target));self.assertNotIn("file.py",json.dumps(target))
        self.assertNotIn("independentTLS",json.dumps(target));self.assertTrue(target["authorization"]["active"])
    def live_scope_for_target(self):
        return {"schema":1,"case":"C02","stage":1,"status":"ready-local-checkpoint","networkName":"fixture-0123456789abcdef",
            "authorization":{"authorizedHostRoles":["publisher"]},"harnessExclusions":s.EXCLUDED,
            "nodes":[{"role":"publisher","sourceNode":"sender","address":"172.26.0.3","fileRoot":"/work/estate/1/files",
                "files":[{"path":"/work/estate/1/files/apps/source/file.py","sha256":D,"artifactRef":"not-for-collector"}],
                "repositories":["/work/estate/1/files/apps/source"],"ssh":{"account":"fixture","port":2222,"hostKeyPublic":"ssh-ed25519 ABC","hostKeyFingerprint":"SHA256:hostkey","status":"listener-ready-not-authenticated-by-external-scanner"}}],
            "network":[{"role":"publisher","address":"172.26.0.3","port":8443,"sni":"fixture.test","runtimeLeafSHA256":"c"*64,"sourceLeafSHA256":"d"*64,"independentTLS":{"leafSHA256":"c"*64}}]}
    def test_target_network_only_no_file_authority(self):
        scope=self.live_scope_for_target();scope["authorization"]["authorizedHostRoles"]=[]
        t=s.target_manifest(scope,"b"*64)
        self.assertEqual(t["nodes"][0]["readRoots"],[]);self.assertIsNone(t["nodes"][0]["ssh"]);self.assertEqual(len(t["network"]),1)
    def test_target_closed_loses_current_authority_and_keeps_ready_receipt(self):
        with tempfile.TemporaryDirectory() as folder:
            p=pathlib.Path(folder)/"scope-round-1.json";s.lab.record(p,self.live_scope_for_target())
            receipt={"scopeManifests":[{"stage":1,"status":"open"}]}
            s.publish_target(p,1,receipt)
            ready=p.with_name("target-round-1.ready.json");ready_bytes=ready.read_bytes()
            self.assertEqual(receipt["scopeManifests"][0]["targetReadySHA256"],s.lab.sha(ready_bytes))
            s.close_checkpoint(p,receipt,1)
            closed=json.loads(p.with_name("target-round-1.json").read_bytes())
            self.assertEqual(closed["status"],"closed-checkpoint");self.assertFalse(closed["authorization"]["active"])
            self.assertEqual(closed["authorization"]["authorizedHostRoles"],[]);self.assertIsNone(closed["nodes"][0]["ssh"])
            self.assertEqual(ready.read_bytes(),ready_bytes)
            self.assertEqual(closed["referenceScopeSHA256"],s.lab.sha(p.read_bytes()))
            self.assertIn("targetFinalSHA256",receipt["scopeManifests"][0])
    def test_target_interrupted_no_authority(self):
        with tempfile.TemporaryDirectory() as folder:
            p=pathlib.Path(folder)/"scope-round-1.json";s.lab.record(p,self.live_scope_for_target())
            receipt={"scopeManifests":[{"stage":1,"status":"open"}]};s.publish_target(p,1,receipt)
            s.close_checkpoint(p,receipt,1,{"publisher":"closure unverified"})
            closed=json.loads(p.with_name("target-round-1.json").read_bytes())
            self.assertEqual(closed["status"],"interrupted-checkpoint");self.assertFalse(closed["authorization"]["active"])
    def test_target_rejects_current_root_escape(self):
        scope=self.live_scope_for_target();scope["nodes"][0]["repositories"]=["/work/estate/1/files/../other-round"]
        with self.assertRaises(ValueError):s.target_manifest(scope,"b"*64)
    def test_target_rejects_harness_port_or_nonprivate_address(self):
        scope=self.live_scope_for_target();scope["network"][0]["port"]=2222
        with self.assertRaises(ValueError):s.target_manifest(scope,"b"*64)
        scope=self.live_scope_for_target();scope["nodes"][0]["address"]="8.8.8.8"
        with self.assertRaises(ValueError):s.target_manifest(scope,"b"*64)
    def test_ssh_authentication_log_summary_is_not_a_scan_claim(self):
        import remote_access_node as access
        raw=b"Accepted publickey for fixture from 10.0.0.5 port 2223 ssh2: ED25519 SHA256:public\nFailed publickey for fixture from 10.0.0.6 port 2224 ssh2\nother message"
        result=access.access_log_summary(raw)
        self.assertEqual(result["acceptedPublicKeyEvents"],1)
        self.assertEqual(result["failedPublicKeyEvents"],1)
        self.assertEqual(result["logSHA256"],s.lab.sha(raw))
        self.assertNotIn("10.0.0.5",json.dumps(result));self.assertIn("not a material-read",result["classification"])
    def test_manual_cleanup_marks_current_target_interrupted_before_resources(self):
        import containers
        from unittest.mock import patch
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as folder:
            root=pathlib.Path(folder);p=root/"scope-round-1.json";s.lab.record(p,self.live_scope_for_target())
            receipt={"case":"C02","scopeManifests":[{"stage":1,"status":"open"}]};s.publish_target(p,1,receipt)
            s.lab.record(root/"state.json",{"context":"test"});s.lab.record(root/"receipt.json",receipt)
            def remove(engine,state):
                self.assertEqual(json.loads((root/"target-round-1.json").read_bytes())["status"],"interrupted-checkpoint")
                self.assertEqual(json.loads((root/"receipt.json").read_bytes())["scopeManifests"][0]["status"],"interrupted")
                return {"verified":True}
            with patch.object(containers.lab,"Engine"),patch.object(containers,"remove_owned",side_effect=remove):
                containers.stop(SimpleNamespace(out=root,context="test",docker="docker"))
            self.assertTrue(json.loads((root/"receipt.json").read_bytes())["manualCleanup"]["verified"])
if __name__=="__main__":unittest.main()
