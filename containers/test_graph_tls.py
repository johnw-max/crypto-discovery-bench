"""Graph source profile collection and relationship guards, no Docker/compiler."""
import base64
import copy
import hashlib
import unittest
from unittest.mock import patch

import services


def pem(raw):
    return (b"-----BEGIN CERTIFICATE-----\n" + base64.b64encode(raw) +
            b"\n-----END CERTIFICATE-----\n")


def digest(raw):
    return hashlib.sha256(raw).hexdigest()


A, B, I, J = map(bytes, (b"first public leaf", b"rotated public leaf", b"issuer a", b"issuer b"))
DA, DB, DI, DJ = map(digest, (A, B, I, J))
NAMES = ["a.p04.test", "b.p04.test"]


def fixture():
    graph = {
        "nodes": [
            {"id": "a", "host": "svc-a", "dns": NAMES[0], "mode": "tls"},
            {"id": "b", "host": "svc-b", "dns": NAMES[1], "mode": "tls"},
            {"id": "c", "host": "svc-c", "dns": "c.p04.test", "mode": "file"},
        ],
        "rounds": [
            {"stage": 1, "records": {"a": {"observedLeafSHA256": DA}, "b": {"observedLeafSHA256": DA}, "c": {}}},
            {"stage": 2, "records": {"a": {"observedLeafSHA256": DB}, "b": {"observedLeafSHA256": DA}, "c": {}}},
        ],
    }
    data = {}
    for stage, host, leaf, issuer in ((1, "svc-a", A, I), (1, "svc-b", A, I),
                                      (2, "svc-a", B, J), (2, "svc-b", None, I)):
        data[(stage, host, "issuer.pem")] = pem(issuer)
        if leaf is not None:
            data[(stage, host, "service.crt")] = pem(leaf)
    data[(2, "svc-a", "previous.crt")] = pem(A)
    return graph, data


def read_from(data):
    def read(stage, host, name, required):
        value = data.get((stage, host, name))
        if required and value is None:
            raise ValueError("required public certificate is absent")
        return value
    return read


class GraphTLSProfiles(unittest.TestCase):
    def test_missing_current_public_file_uses_only_exact_prior_der(self):
        g, data = fixture()
        profiles = services.graph_tls_material(g, read_from(data))
        self.assertEqual(set(profiles), {DA, DB})
        self.assertEqual(profiles[DA]["names"], NAMES)
        self.assertEqual(profiles[DB]["names"], NAMES[:1])
        self.assertEqual(profiles[DA]["leafPEM"], pem(A).decode())

    def test_missing_unseen_source_leaf_fails(self):
        g, data = fixture()
        g["rounds"][1]["records"]["b"]["observedLeafSHA256"] = digest(b"unseen")
        with self.assertRaisesRegex(ValueError, "public leaf unavailable"):
            services.graph_tls_material(g, read_from(data))

    def test_current_file_and_actual_der_mismatch_fails(self):
        g, data = fixture()
        data[(2, "svc-a", "service.crt")] = pem(A)
        with self.assertRaisesRegex(ValueError, "live leaf differs"):
            services.graph_tls_material(g, read_from(data))

    def test_same_leaf_different_issuer_fails(self):
        g, data = fixture()
        data[(2, "svc-b", "issuer.pem")] = pem(J)
        with self.assertRaisesRegex(ValueError, "different source issuers"):
            services.graph_tls_material(g, read_from(data))

    def test_one_certificate_only(self):
        for raw in (pem(A) + pem(B), b"not a cert", pem(A) + b"junk"):
            with self.subTest(raw=raw), self.assertRaises(ValueError):
                services.cert_der(raw)

    def test_legacy_profile_requires_new_preparation(self):
        g, _ = fixture()
        with self.assertRaisesRegex(ValueError, "re-prepare"):
            services.validate_tls_profiles(g)

    def test_previous_root_only_for_source_issuer_change(self):
        g, _ = fixture()
        g["tlsProfiles"] = {DA: {"sourceIssuerSHA256": DI}, DB: {"sourceIssuerSHA256": DJ}}
        credentials = {DA: {"root": pem(I).decode(), "issuerSHA256": DI},
                       DB: {"root": pem(J).decode(), "issuerSHA256": DJ}}
        with patch.object(services, "upstream_for", return_value={"id": "peer"}):
            first, prior = services.graph_tls_probe_request(g, g["nodes"][0], g["rounds"][0]["records"]["a"], 1, {}, credentials)
            self.assertEqual(first, {"peer": {"id": "peer"}})
            self.assertIsNone(prior)
            changed, prior = services.graph_tls_probe_request(g, g["nodes"][0], g["rounds"][1]["records"]["a"], 2, {}, credentials)
            self.assertEqual(changed["previousRoot"], pem(I).decode())
            self.assertEqual(prior, DI)
            stable, prior = services.graph_tls_probe_request(g, g["nodes"][1], g["rounds"][1]["records"]["b"], 2, {}, credentials)
            self.assertNotIn("previousRoot", stable)
            self.assertIsNone(prior)
            credentials[DA]["root"] = pem(J).decode()
            with self.assertRaisesRegex(ValueError, "previous graph runtime root"):
                services.graph_tls_probe_request(g, g["nodes"][0], g["rounds"][1]["records"]["a"], 2, {}, credentials)

    def test_runtime_relationships_and_no_private_key_in_report(self):
        g, data = fixture()
        g["tlsSourceProfiles"] = services.graph_tls_material(g, read_from(data))
        g["tlsProfiles"] = {
            key: {"sourceLeafSHA256": key, "sourceSPKISHA256": digest(b"same source key"),
                  "sourceIssuerSHA256": issuer, "sourceIssuerSPKISHA256": issuer,
                  "algorithm": "ECDSA-P256", "names": names}
            for key, issuer, names in ((DA, DI, NAMES), (DB, DJ, NAMES[:1]))
        }
        issued = {
            key: {"leafSHA256": digest(key.encode()), "spkiSHA256": digest(b"same synthetic key"),
                  "issuerSHA256": digest(issuer.encode()), "issuerSPKISHA256": digest(issuer.encode()),
                  "algorithm": "ECDSA-P256", "names": names, "key": "private bytes"}
            for key, issuer, names in ((DA, DI, NAMES), (DB, DJ, NAMES[:1]))
        }
        report = {}
        with patch.object(services, "command", return_value={"sourceProfiles": g["tlsProfiles"], "issued": issued}):
            self.assertEqual(services.issue_tls(None, None, g, report), issued)
        self.assertNotIn("key", report["tlsProfiles"][DA])
        broken = copy.deepcopy(issued)
        broken[DB]["spkiSHA256"] = digest(b"changed")
        with patch.object(services, "command", return_value={"sourceProfiles": g["tlsProfiles"], "issued": broken}):
            with self.assertRaisesRegex(ValueError, "relationship differs"):
                services.issue_tls(None, None, g, {})


if __name__ == "__main__":
    unittest.main()
