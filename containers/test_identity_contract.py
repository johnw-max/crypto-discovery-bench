"""Source identity closure and fail-closed regressions independent of runtime readback."""
import json
import tempfile
import unittest
from pathlib import Path

import containers
import lab
import remote_scope
from test_remote_scope import make, D


class IdentityTests(unittest.TestCase):
    def source(self, root, rounds):
        case = root / "C02"
        case.mkdir()
        pins = {}
        for stage, targets in enumerate(rounds, 1):
            path = case / f"round-{stage}" / "scope.json"
            path.parent.mkdir()
            raw = json.dumps({"phase": stage, "targets": targets}).encode()
            path.write_bytes(raw)
            pins[f"round-{stage}/scope.json"] = lab.sha(raw)
        (case / "files.json").write_text(json.dumps(pins), encoding="utf8")
        return case

    def fixture(self):
        p, n = make()
        p["participants"] = {"publisher": {"sourceRole": "sender"}, "receiver": {"sourceRole": "recipient"}}
        p["rounds"][0]["stage"] = 1
        p["rounds"][1]["stage"] = 2
        p["rounds"][0]["profiles"].append({"role": "relay", "sourceLeaf": D})
        p["rounds"][0]["destination"] = "publisher"
        targets = [
            {"node": "sender", "dns": "dispatch-sender.test", "port": 49201, "alias": "dispatch", "der": D},
            {"node": "recipient", "dns": "handoff-recipient.test", "port": 49202, "alias": "handoff", "der": D},
            {"node": "sender", "dns": "publisher.test", "port": 49203, "alias": "a", "der": D},
        ]
        n["nodes"]["publisher"]["rounds"][0]["endpoints"][0]["sourceEndpoint"] = lab.endpoint_identity("sender", "publisher.test", 49203)
        return p, n, targets

    def test_source_scope_requires_real_handoff_identity_even_when_forwarding_disabled(self):
        p, n, targets = self.fixture()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case = self.source(root, [targets, []])
            with self.assertRaises(ValueError):
                containers.verify_source_endpoints(case, p, n, None, None)
            containers.bind_business_leaves(p, root, "C02")
            containers.verify_source_endpoints(case, p, n, None, None)
            endpoints = remote_scope.expected(p, n)["rounds"][0]["network"]
            self.assertEqual({x["sni"] for x in endpoints}, {t["dns"] for t in targets})
            source = {x["sni"]: x["sourceEndpoint"]["port"] for x in endpoints}
            self.assertEqual(source["handoff-recipient.test"], 49202)
            self.assertEqual(next(e["port"] for e in endpoints if e["sni"] == "handoff-recipient.test"), 8441)
            # Runtime set equality alone could not detect this dropped source listener.
            p["rounds"][0]["profiles"].pop()
            with self.assertRaises(ValueError):
                containers.verify_source_endpoints(case, p, n, None, None)

    def test_missing_duplicate_mismatched_dispatch_fails(self):
        for kind in ("missing", "duplicate", "wrong_node"):
            p, n, targets = self.fixture()
            if kind == "missing": targets.pop(0)
            elif kind == "duplicate": targets.append(dict(targets[0]))
            else: targets[0]["node"] = "wrong"
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as temp:
                root = Path(temp)
                self.source(root, [targets, []])
                with self.assertRaises(ValueError):
                    containers.bind_business_leaves(p, root, "C02")

    def test_unmatched_source_target_fails_even_if_target_manifest_self_consistent(self):
        p, n, targets = self.fixture()
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            case = self.source(root, [targets, []])
            containers.bind_business_leaves(p, root, "C02")
            n["nodes"]["publisher"]["rounds"][0]["endpoints"][0]["sourceEndpoint"]["port"] = 49204
            with self.assertRaises(ValueError):
                containers.verify_source_endpoints(case, p, n, None, None)

    def test_source_node_mismatch_rejected_not_silently_overridden(self):
        p,n,targets=self.fixture()
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            self.source(root,[targets,[]])
            containers.bind_business_leaves(p,root,"C02")
            n["nodes"]["publisher"]["rounds"][0]["endpoints"][0]["sourceEndpoint"]["node"]="other"
            with self.assertRaisesRegex(ValueError,"different business node"):
                remote_scope.expected(p,n)

    def test_mixed_round_source_identity_is_rejected(self):
        p,n,targets=self.fixture()
        with tempfile.TemporaryDirectory() as temp:
            root=Path(temp)
            self.source(root,[targets,[]])
            containers.bind_business_leaves(p,root,"C02")
            n["nodes"]["publisher"]["rounds"][1]["endpoints"]=[{"dns":"other.test","port":8502,"sourceLeaf":D}]
            with self.assertRaisesRegex(ValueError,"complete source identities across both rounds"):
                remote_scope.expected(p,n)

    def test_source_listener_partition_is_preserved(self):
        p,n,_ = self.fixture()
        # Existing publisher endpoint and new SNI share one source socket.
        endpoints = n["nodes"]["publisher"]["rounds"][0]["endpoints"]
        endpoints.append({"dns":"alternate.test", "port":8501, "sourceLeaf":D,
                          "sourceEndpoint":lab.endpoint_identity("sender","alternate.test",49203)})
        base = [{"role":"publisher","port":ep["port"],"sourceEndpoint":ep["sourceEndpoint"]} for ep in endpoints]
        remote_scope.validate_listener_topology(base)
        base[1]["port"] = 8502
        with self.assertRaisesRegex(ValueError,"split"):
            remote_scope.validate_listener_topology(base)
        base[1]["port"] = 8501
        base[1]["sourceEndpoint"] = lab.endpoint_identity("sender","alternate.test",49204)
        with self.assertRaisesRegex(ValueError,"collapsed"):
            remote_scope.validate_listener_topology(base)

    def test_source_connection_only_no_oracle_and_closed_manifest(self):
        from test_remote_scope import ScopeTests
        scope = ScopeTests().live_scope_for_target()
        scope["network"][0]["sourceNode"] = "sender"
        scope["network"][0]["sourceEndpoint"] = lab.endpoint_identity("sender", "fixture.test", 49000)
        target = remote_scope.target_manifest(scope, D)
        self.assertEqual(target["network"][0]["sourceEndpoint"], {"node": "sender", "dns": "fixture.test", "port": 49000})
        self.assertNotIn("sourceLeafSHA256", json.dumps(target))
        self.assertNotIn("runtimeLeafSHA256", json.dumps(target))
        scope["status"] = "closed-checkpoint"
        self.assertEqual(remote_scope.target_manifest(scope, D)["network"], [])


if __name__ == "__main__":
    unittest.main()
