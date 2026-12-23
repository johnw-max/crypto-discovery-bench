import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import evidence_index as e

class EvidenceIndexTests(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.root = Path(self.folder.name)
        for name, contents in (("source.json", b"release manifest"), ("input.json", b"public packet"),
                               ("output.txt", b"respondent output"), ("scope.json", b"current scope")):
            (self.root / name).write_bytes(contents)
        self.spec = {"case": "finance01", "round": None, "profile": "fixed-discovery", "sourceRelease": "release-1",
                     "metadata": {"collector": "example-tool", "collectorVersion": None, "model": None, "observedAt": "2026-01-01T12:00:00+00:00"},
                     "artifacts": [{"id": name, "kind": kind, "state": "present", "path": filename} for name,kind,filename in
                                   (("release","source","source.json"),("packet","input","input.json"),("answer","output","output.txt"))]}
    def build(self, name="one", spec=None, **kw):
        f = self.root / (name + "-spec.json")
        f.write_text(json.dumps(self.spec if spec is None else spec), encoding="utf-8")
        index = self.root / (name + "-index.json")
        result = e.seal(f,self.root,index,**kw)
        return index,result["indexSHA256"]
    def test_matches_and_missing_metadata(self):
        idx,h = self.build()
        result=e.verify(idx,self.root,h)
        self.assertEqual(result["status"],"MATCH")
        self.assertEqual(result["metadataNotSupplied"],["collectorVersion","model"])
        with self.assertRaises(FileExistsError):
            self.build()
    def test_changed_raw_output_or_index_rejected(self):
        idx,h=self.build()
        (self.root/"output.txt").write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError,"byte mismatch"):
            e.verify(idx,self.root,h)
        idx.write_bytes(idx.read_bytes()+b" ")
        with self.assertRaisesRegex(ValueError,"reviewer-held hash"):
            e.verify(idx,self.root,h)
    def test_missing_evidence_is_incomplete(self):
        self.spec["artifacts"][2]={"id":"answer","kind":"output","state":"missing","reason":"collector did not respond"}
        idx,h=self.build()
        self.assertEqual(e.verify(idx,self.root,h)["status"],"INCOMPLETE")
    def test_path_escape_duplicate_and_bad_time(self):
        for path in ("../source.json","C:/example","/etc/passwd","source.json"):
            s=copy.deepcopy(self.spec);s["artifacts"][2]["path"]=path
            with self.assertRaises(ValueError): self.build(spec=s)
        s=copy.deepcopy(self.spec);s["metadata"]["observedAt"]="2026-01-01T12:00:00"
        with self.assertRaises(ValueError): self.build(spec=s)
        s=copy.deepcopy(self.spec);s["artifacts"][2]["id"]="release"
        with self.assertRaises(ValueError): self.build(spec=s)
    def test_combined_link_exact_prior_and_source(self):
        prior,h=self.build()
        s=copy.deepcopy(self.spec);s["profile"]="fixed-combined"
        idx,k=self.build("two",s,prior=prior,prior_sha=h)
        self.assertEqual(e.verify(idx,self.root,k,prior=prior,prior_sha=h)["status"],"MATCH")
        with self.assertRaises(ValueError): e.verify(idx,self.root,k)
        with self.assertRaises(ValueError): self.build("bad",s,prior=prior,prior_sha="0"*64)
        s["case"]="finance02"
        with self.assertRaises(ValueError): self.build("other",s,prior=prior,prior_sha=h)
        s["case"]="finance01";(self.root/"source.json").write_bytes(b"other release bytes")
        with self.assertRaises(ValueError): self.build("wrong-source",s,prior=prior,prior_sha=h)
    def test_unlinked_combined_not_complete(self):
        self.spec["profile"]="fixed-combined"
        with self.assertRaises(ValueError): self.build()
        idx,h=self.build("unlinked",unlinked="only combined input was available")
        self.assertEqual(e.verify(idx,self.root,h)["status"],"INCOMPLETE")
    def test_live_scope_declared_and_round_required(self):
        self.spec["profile"]="authorized-host";self.spec["round"]=1
        with self.assertRaises(ValueError): self.build()
        self.spec["artifacts"].append({"id":"scope","kind":"scope","state":"present","path":"scope.json"})
        self.spec["artifacts"]=[a for a in self.spec["artifacts"] if a["kind"]!="input"]
        idx,h=self.build("host")
        self.assertEqual(e.verify(idx,self.root,h)["status"],"MATCH")
        self.spec["round"]=3
        with self.assertRaises(ValueError): self.build("badround")

if __name__=="__main__":
    unittest.main()
