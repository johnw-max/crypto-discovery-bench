"""Pure adapter regressions; complete native archive acceptance is separate."""
import json
import unittest
from pathlib import Path
import channels

class ArchiveTransport(unittest.TestCase):
    def test_source_policy_distinguishes_configured_observed(self):
        witness={"der":"a"*64,"status":200,"tls":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"}
        base=dict(provenance={"routes.py":"b"*64},leaf="a"*64,readback_sha="c"*64)
        front=channels.archive_transport(**base,origin=False,position=2,witness=witness)
        first=channels.archive_transport(**base,origin=True,position=1,witness=witness)
        cached=channels.archive_transport(**base,origin=True,position=2,witness=None)
        self.assertIsNone(front["sourceConfiguredGroup"])
        self.assertIsNone(first["sourceConfiguredGroup"])
        self.assertEqual(cached["sourceConfiguredGroup"],"P-256")
        self.assertIsNone(cached["sourceObservedTLS"])
        self.assertIsNone(cached["sourceObservedGroup"])
        self.assertIsNone(cached["sourceObservedALPN"])
        self.assertEqual(front["sourceObservedTLS"],"TLSv1.3")
        self.assertEqual(front["sourceObservedCipher"],"TLS_AES_256_GCM_SHA384")
        self.assertEqual(cached["sourceConfiguredALPN"],["http/1.1"])
    def test_wrong_leaf_observation_fails_closed(self):
        with self.assertRaises(ValueError):
            channels.archive_transport({},origin=True,position=2,leaf="b"*64,readback_sha="c"*64,
              witness={"der":"a"*64,"status":200,"tls":"TLSv1.3","cipher":"TLS_AES_256_GCM_SHA384"})
    def test_boot_config_group_propagates_only_second_origin(self):
        front={"leafSHA256":"a","spkiSHA256":"b","trust":"c"}
        back={"leafSHA256":"d","spkiSHA256":"e","trust":"f"}
        routes=[{"sourceFrontLeaf":"front","sourceOriginLeaf":"back","originRole":f"origin-{i}",
                 "packetSHA256":"0","originDNS":f"origin-{i}.test","dns":f"front-{i}.test",
                 "effectivePolicy":"cached","packet":"AA==",
                 "originTransport":{"sourceConfiguredGroup":"P-256" if i==2 else None}} for i in (1,2)]
        configs=channels.boot_configs({"rounds":[{"stage":1,"routes":routes}]},{"front":front,"back":back})
        self.assertEqual(configs["origin-2"]["rounds"][1][0]["group"],"P-256")
        self.assertEqual(configs["origin-1"]["rounds"][1][0]["group"],"")
        self.assertNotIn("group",configs["edge"]["rounds"][1][0])

if __name__=="__main__": unittest.main()
