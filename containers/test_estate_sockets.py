import unittest
import estate

def ep(alias,dns,native):
    return {"alias":alias,"dns":dns,"sourceEndpoint":{"node":"node-02","dns":dns,"port":native},"sourceCryptoProfile":{"schema":1}}
def cell(*items):
    return {"endpoints":list(items)}

class SocketTests(unittest.TestCase):
    def test_group_stable_across_native_port_changes(self):
        cells={1:cell(ep("first","a.test",9443),ep("second","b.test",9443),ep("second","b.test",9444)),
               2:cell(ep("second","b.test",1234),ep("first","a.test",1234),ep("second","b.test",9999))}
        ports=estate.allocate_socket_ports("node-02",cells)
        self.assertEqual(2,len(ports))
        for phase in cells.values():
            self.assertEqual(set(ports),estate.validate_socket_partition("node-02",phase["endpoints"]))
        mapped=lambda phase:{(x["alias"],x["sourceEndpoint"]["port"]):x["port"] for x in phase["endpoints"]}
        one,two=map(mapped,cells.values())
        self.assertEqual(one["first",9443],one["second",9443])
        self.assertEqual(one["second",9443],two["second",1234])
        self.assertEqual(one["second",9444],two["second",9999])
        self.assertNotEqual(one["second",9443],one["second",9444])
    def test_signature_duplicate_and_retained_source_socket(self):
        cells={1:cell(ep("a","a.test",100),ep("a","a.test",101)),
               2:cell(ep("a","a.test",101))}
        estate.allocate_socket_ports("node-02",cells)
        self.assertEqual(cells[1]["endpoints"][1]["port"],cells[2]["endpoints"][0]["port"])
    def test_partition_reject_split_collapse_and_duplicate_sni(self):
        a,b=ep("a","a.test",443),ep("b","b.test",443)
        a["port"],b["port"]=8501,8502
        with self.assertRaises(ValueError):estate.validate_socket_partition("node-02",[a,b])
        b["sourceEndpoint"]["port"]=444;b["port"]=8501
        with self.assertRaises(ValueError):estate.validate_socket_partition("node-02",[a,b])
        c=ep("different","a.test",443);c["port"]=8501
        with self.assertRaises(ValueError):estate.validate_socket_partition("node-02",[a,c])
    def test_validate_scope_port_inventory(self):
        c=cell(ep("a","a.test",443));ports=estate.allocate_socket_ports("node-02",{1:c,2:None})
        desc={"node-02":{"sourceNode":"node-02","rounds":[c,None],"ports":ports}}
        estate.validate_profiles(desc)
        desc["node-02"]["ports"]=[8599]
        with self.assertRaises(ValueError):estate.validate_profiles(desc)

if __name__=="__main__":unittest.main()
