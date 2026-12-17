"""Read-only contract tests. Run with python -B -m unittest -v."""
import copy
import io
import unittest

import bench


class BenchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.docs = bench.case_docs()
        cls.keys = bench.keys_for(cls.docs)
        cls.questions = bench.select(cls.docs, "all")

    def parse(self, *rows):
        source = "\n".join([",".join(bench.HEADER), *rows])
        return bench.responses(io.StringIO(source), self.docs, self.questions)

    def grade(self, answers):
        return bench.evaluate(self.questions, self.keys, answers)["counts"]

    def test_packaged_files(self):
        self.assertGreater(bench.verify_files(), 0)

    def test_reference_round_trip(self):
        rows = []
        for (case, qid) in self.questions:
            entry = self.keys[case][qid]
            evidence = " ".join(reversed(entry["evidence"][0]))
            rows.append(",".join([case, qid, entry["answer"], evidence]))
        self.assertEqual(self.grade(self.parse(*rows))["supported"], len(rows))

    def test_all_alternatives(self):
        for pair, q in self.questions.items():
            case, qid = pair
            entry = self.keys[case][qid]
            for group in entry["evidence"]:
                score = self.grade({pair: (entry["answer"], set(group))})
                self.assertEqual(score["supported"], 1)
                self.assertEqual(score["missing"], len(self.questions) - 1)
            other = next(x for x in q["options"] if x != entry["answer"])
            score = self.grade({pair: (other, set(entry["evidence"][0]))})
            self.assertEqual(score["wrong_choice"], 1)

    def test_missing_is_counted(self):
        self.assertEqual(self.grade({})["missing"], len(self.questions))
        self.assertEqual(self.grade(self.parse("case01,h2,,"))["missing"],
                         len(self.questions))

    def test_wrong_evidence(self):
        for refs in ("", "a6", "a6 k3 s2"):
            example = self.parse("case01,h2,hall_consumes_desk," + refs)
            self.assertEqual(self.grade(example)["evidence_mismatch"], 1)

    def test_unknown_requires_support(self):
        self.assertEqual(self.grade(self.parse("case01,p6,unknown,"))["supported"], 0)
        self.assertEqual(self.grade(self.parse("case01,p6,unknown,g8"))["supported"], 1)

    def test_invalid_rows(self):
        for row in ("case01,h2,unknown,j9", "case01,h2,invalid,", "case01,h2,,k3",
                    "case01,h2,unknown,a6 a6", "case01,h2", "case01,none,,", "none,h2,,"):
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.parse(row)
        with self.assertRaises(ValueError):
            self.parse("case01,h2,,", "case01,h2,unknown,")

    def test_discovery_isolation(self):
        for doc in self.docs.values():
            result = bench.view(doc, "discovery")
            self.assertNotIn("business", result)
            self.assertNotIn("key", result)
            self.assertTrue(all(q["level"] == "discovery" for q in result["questions"]))
        keys = copy.deepcopy(self.keys["case01"])
        keys["h2"]["evidence"] = [["j9"]]
        with self.assertRaises(ValueError):
            bench.validate_key(self.docs["case01"], keys)

    def test_duplicate_key(self):
        with self.assertRaises(ValueError):
            bench.unique_map([("x", 1), ("x", 2)])

    def test_missing_key(self):
        bad = dict(self.keys["case01"])
        bad.pop("h2")
        with self.assertRaises(ValueError):
            bench.validate_key(self.docs["case01"], bad)

    def test_duplicate_or_hidden_fact(self):
        doc = copy.deepcopy(self.docs["case01"])
        doc["discovery"].append(doc["business"][0])
        with self.assertRaises(ValueError):
            bench.validate_case(doc)
        doc = copy.deepcopy(self.docs["case01"])
        doc["questions"][0]["answer"] = "unknown"
        with self.assertRaises(ValueError):
            bench.validate_case(doc)


if __name__ == "__main__":
    unittest.main()
