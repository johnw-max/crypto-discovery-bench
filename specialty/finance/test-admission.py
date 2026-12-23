"""Pure host admission tests, no Docker calls."""
import copy,sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.insert(0,str(Path(__file__).resolve().parent))
import admission as a
A="sha256:"+"a"*64
class Admission(unittest.TestCase):
 def row(self,role):
  return {"Id":A,"Os":"linux","Architecture":"amd64","Config":{"User":"65532:65532" if role=="runtime" else ""},"RepoDigests":[a.ROLE_REFS.get(role,"")]}
 def test_ref(self):
  for bad in ("ubuntu:latest","http://host/image","--privileged","sha256:"+"a"*63):
   with self.assertRaises(ValueError):a.image_ref(bad,"node")
  self.assertEqual(a.image_ref(a.ROLE_REFS["node"],"node"),a.ROLE_REFS["node"])
 def test_runtime(self):
  self.assertEqual(a.validate_image([self.row("runtime")],A,"runtime"),A)
  for key,val in (("Os","windows"),("Architecture","arm64"),("Id","sha256:"+"b"*64)):
   x=self.row("runtime");x[key]=val
   with self.assertRaises(ValueError):a.validate_image([x],A,"runtime")
 def test_role(self):
  x=self.row("node");self.assertEqual(a.validate_image([x],a.ROLE_REFS["node"],"node"),A)
  for key,val in (("Volumes",{"/host":{}}),("Healthcheck",{"Test":["CMD"]}),("ExposedPorts",{"80/tcp":{}})):
   x=self.row("node");x["Config"][key]=val
   with self.assertRaises(ValueError):a.validate_image([x],A,"node")
  x=self.row("python");x["Config"]["Entrypoint"]=["sh"]
  with self.assertRaises(ValueError):a.validate_image([x],A,"python")
 def test_reserve(self):
  for x in [float("nan"),float("inf"),-1,0,1]:
   with self.assertRaises(ValueError):a.reserve(x)
  self.assertEqual(a.reserve(8.8),8.8)
 def test_sanitized(self):
  env=a.finance_env({"BENCH_NODE_IMAGE":A,"DOCKER_HOST":"tcp://example","SECRET":"secret"})
  self.assertEqual(env["BENCH_NODE_IMAGE"],A)
  self.assertNotIn("DOCKER_HOST",env);self.assertNotIn("SECRET",env)
if __name__=="__main__":unittest.main()
