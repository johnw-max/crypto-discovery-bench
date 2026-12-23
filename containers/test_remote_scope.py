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
            "verifiedServices":[{"port":8501,"leafSHA256":runtime}]}]}]},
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
if __name__=="__main__":unittest.main()
