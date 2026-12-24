"""Pin/observation binding tests; no container or original credentials."""
import json
import hashlib
from pathlib import Path
import tempfile
import unittest
import copy

import lab
import estate
import tls_profiles

def write(base, path, data, pins):
    raw=data if isinstance(data,bytes) else json.dumps(data).encode()
    dest=base/path;dest.parent.mkdir(parents=True,exist_ok=True);dest.write_bytes(raw)
    pins[path]=lab.sha(raw)

class OrdinaryTLS(unittest.TestCase):
    def init_current(self, tmp):
        base=Path(tmp)/"source";root=Path(tmp)/"observed"/"C04"
        pins={};sealed={}
        write(base,"catalog.json",{"C04":{"entry":"current"}},pins)
        layout="estate/current/environment/cases/C04/layout.json"
        leaf="a"*64
        spec={"identities":{"c1":{"algorithm":"RSA3072","subject":"server","ca":False,"own":False,"issuer":"i1","dns":["server.test"]}},
              "rounds":[{"services":[{"node":"node","address":"server.test:443","cert":"c1","version":"1.2","group":"X25519MLKEM768"}]}]*2}
        write(base,layout,spec,pins)
        write(base,"estate/current/environment/lab.py",b"# public generator fixture",pins)
        write(base,"estate/current/environment/local_crypto.py",b"# public profile fixture",pins)
        write(root,"operations/startup.json",{"source":{"layout.json":pins[layout]}},sealed)
        for n in (1,2):
            v={"node":"node","alias":"server.test:443","dns":"server.test","ip":"127.0.1.2","port":40000,"der":leaf}
            write(root,f"round-{n}/scope.json",{"phase":n,"targets":[v]},sealed)
            write(root,f"operations/r{n}/scope.json",{"round":n,"targets":["tls://127.0.1.2:40000#server.test"],
                     "verified":[{"node":"node","address":"server.test:443","port":40000,"peer_sha256":leaf,"tls":"TLSv1.2","cipher":"ECDHE-RSA-AES256-GCM-SHA384"}]},sealed)
        (root/"files.json").write_text(json.dumps(sealed))
        return base,pins,root,sealed
    def test_current_profile_measured_and_hybrid_unmeasured(self):
        with tempfile.TemporaryDirectory() as tmp:
            base,pins,root,_=self.init_current(tmp)
            ans=tls_profiles.bind(base,pins,root,"C04")
            a=next(iter(ans[1].values()));b=next(iter(ans[2].values()))
            self.assertEqual(a["sourceKeyAlgorithm"],"RSA");self.assertEqual(a["sourceKeyBits"],3072)
            self.assertEqual(a["sourceObservedTLS"],"TLSv1.2")
            self.assertEqual(a["sourceConfiguredGroup"],"X25519MLKEM768")
            self.assertFalse(a["sourceGroupAppliedByGenerator"]);self.assertIsNone(a["sourceObservedGroup"])
            self.assertIsNone(a["sourceSPKISHA256"]);self.assertIsNone(a["sourceCertificateDER"])
            self.assertEqual(a["sourceKeyIdentity"],b["sourceKeyIdentity"])
            self.assertEqual(a["sourceIssuerIdentity"],b["sourceIssuerIdentity"])
    def test_tampered_public_config_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base,pins,root,_=self.init_current(tmp)
            path=base/"estate/current/environment/cases/C04/layout.json"
            path.write_bytes(path.read_bytes()+b" ")
            with self.assertRaises(ValueError):tls_profiles.bind(base,pins,root,"C04")
    def test_wrong_resealed_endpoint_refused(self):
        # A re-sealed manifest is not enough: the independent original
        # operations witness and later runtime target must describe same peer.
        with tempfile.TemporaryDirectory() as tmp:
            base,pins,root,sealed=self.init_current(tmp)
            name="round-1/scope.json";data=lab.read_json(root/name)
            data["targets"][0]["port"]=40001
            write(root,name,data,sealed);(root/"files.json").write_text(json.dumps(sealed))
            with self.assertRaises(ValueError):tls_profiles.bind(base,pins,root,"C04")
    def test_resealed_observed_version_contradiction_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base,pins,root,sealed=self.init_current(tmp)
            name="operations/r1/scope.json";data=lab.read_json(root/name)
            data["verified"][0]["tls"]="TLSv1.3"
            write(root,name,data,sealed);(root/"files.json").write_text(json.dumps(sealed))
            with self.assertRaises(ValueError):tls_profiles.bind(base,pins,root,"C04")
    def test_missing_current_observation_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            base,pins,root,sealed=self.init_current(tmp)
            name="operations/r1/scope.json";data=lab.read_json(root/name)
            data["verified"]=[]
            write(root,name,data,sealed);(root/"files.json").write_text(json.dumps(sealed))
            with self.assertRaises(ValueError):tls_profiles.bind(base,pins,root,"C04")
    def test_detailed_summary_no_raw_certificate_material(self):
        profile={"sourceCertificateDER":"encoded-public", "sourceIssuerDER":"encoded-public-ca",
                 "sourceKeyAlgorithm":"RSA","sourceObservedTLS":None}
        self.assertEqual(tls_profiles.summary(profile),{"sourceKeyAlgorithm":"RSA","sourceObservedTLS":None})
    def test_ordinary_missing_profile_refused_after_alignment(self):
        with self.assertRaises(ValueError):
            estate.validate_profiles({"node-01":{"sourceNode":"node","ports":[8501],"rounds":[{"endpoints":[{"dns":"server.test","port":8501,"sourceEndpoint":{"node":"node","dns":"server.test","port":443}}]},None]}})
        estate.validate_profiles({"node-01":{"sourceNode":"node","ports":[],"rounds":[{"endpoints":[]},None]}})
if __name__=="__main__":unittest.main()
