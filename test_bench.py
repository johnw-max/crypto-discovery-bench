"""Contract tests for the public reader. No writes, network or subprocesses."""
import copy
import io
import unittest

import bench


class TestBenchmark(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = bench.case_docs()
        cls.keys = bench.keys_for(cls.docs)
        cls.tasks = bench.select(cls.docs, "all")

    def parse(self, *rows):
        source = "\n".join([",".join(bench.HEADER), *rows])
        return bench.responses(io.StringIO(source), self.docs, self.tasks, self.keys)

    def test_release(self):
        self.assertGreater(bench.verify_files(), 64)
        self.assertEqual(len(self.docs), 32)
        self.assertEqual(len(self.tasks), 192)
        self.assertEqual(sum(len(d["systems"]) for d in self.docs.values()), 254)

    def test_partitions(self):
        views = [set(bench.select(self.docs, v)) for v in bench.LEVELS]
        self.assertEqual(list(map(len, views)), [54, 138])
        self.assertFalse(views[0] & views[1])
        self.assertEqual(views[0] | views[1], set(self.tasks))
        for doc in self.docs.values():
            for level in bench.LEVELS:
                obj = bench.view(doc, level)
                self.assertEqual("business" in obj, level == "combined")
                for question in obj["questions"]:
                    self.assertEqual(set(question), {"id", "level", "stage", "prompt"})
                    self.assertEqual(question["level"], level)

    def test_reference_sets_and_errors(self):
        for pair, task in self.tasks.items():
            case, qid = pair
            target = self.keys[case][qid]

            def grade(answer, refs):
                line = ",".join([case, qid, answer, " ".join(refs)])
                report = bench.evaluate({pair: task}, self.keys, self.parse(line))
                return report["results"][0]["result"]

            with self.subTest(case=case, question=qid):
                for group in target["evidence"]:
                    self.assertEqual(grade(target["answer"], reversed(group)), "supported")
                    for code in target["codes"]:
                        if code != target["answer"]:
                            self.assertEqual(grade(code, group), "wrong_decision")
                    self.assertEqual(grade(target["answer"], []), "evidence_mismatch")
                self.assertEqual(grade("", []), "missing")

    def test_fixed_denominator(self):
        blank = bench.evaluate(self.tasks, self.keys, {})
        self.assertEqual(blank["counts"]["missing"], 192)
        for stage in blank["stages"].values():
            self.assertEqual(stage["total"], 32)

    def test_bad_rows(self):
        row = "finance01,q1,other,d01"
        for lines in [(row, row), ("unknown,q1,other,d01",), ("finance01,q1,other,b01",),
                      ("finance01,q1,other,d01 d01",), ("finance01,q1,,d01",),
                      ("finance01,q1,invalid,d01",), ("finance01,q1,other,d99",),
                      ("finance01,q1",), ("finance01,q7,other,d01",)]:
            with self.assertRaises(ValueError):
                self.parse(*lines)

    def test_bad_key_and_question(self):
        doc = self.docs["finance01"]
        key = copy.deepcopy(self.keys["finance01"])
        key["q1"]["evidence"] = [["b01"]]
        with self.assertRaises(ValueError):
            bench.validate_key(doc, key)
        wrong = copy.deepcopy(doc)
        wrong["questions"][0]["answer"] = "other"
        with self.assertRaises(ValueError):
            bench.validate_case(wrong)

    def test_example(self):
        scope = bench.select({"finance01": self.docs["finance01"]}, "all")
        with (bench.ROOT / "examples/coding.csv").open(encoding="utf-8", newline="") as f:
            submitted = bench.responses(f, self.docs, scope, self.keys)
        got = bench.evaluate(scope, self.keys, submitted)["counts"]
        self.assertEqual(got, dict(total=6, supported=3, wrong_decision=1,
                                   evidence_mismatch=1, missing=1))


if __name__ == "__main__":
    unittest.main()
