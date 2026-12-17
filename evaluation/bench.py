"""Read-only case exporter and scorer for reviewer-coded decisions. Python 3.10+."""
import argparse
import csv
import hashlib
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent
STAGES = ("inventory", "dependency", "asset_risk", "system_risk", "engineering", "roadmap")
LEVELS = ("discovery", "combined")
HEADER = ["case", "question", "answer", "evidence"]
ID = re.compile(r"[a-z][a-z0-9_]*")


def check(condition, message):
    if not condition:
        raise ValueError(message)


def unique_map(pairs):
    obj = {}
    for k, v in pairs:
        check(k not in obj, "duplicate JSON field " + k)
        obj[k] = v
    return obj


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_map)


def fields(record, names):
    check(isinstance(record, dict) and set(record) == set(names.split()),
          "expected fields " + names)


def words(value):
    return isinstance(value, str) and bool(value.strip())


def identifier(value):
    return isinstance(value, str) and bool(ID.fullmatch(value))


def unique(values, minimum, valid):
    return (isinstance(values, list) and len(values) >= minimum
            and all(valid(s) for s in values) and len(values) == len(set(values)))


def records(items, names, minimum=1):
    check(isinstance(items, list) and len(items) >= minimum, "missing records")
    seen = set()
    for item in items:
        fields(item, names)
        code = item["id"]
        check(identifier(code) and code not in seen, "invalid or duplicate id")
        seen.add(code)
    return seen


def validate_case(doc):
    fields(doc, "id title context systems discovery business questions")
    check(identifier(doc["id"]) and words(doc["title"]) and words(doc["context"]),
          "invalid case metadata")

    systems = records(doc["systems"], "id name", 3)
    check(all(words(row["name"]) for row in doc["systems"]), "invalid system")
    evidence = set()
    for layer in ("discovery", "business"):
        names = "id round source fact"
        if layer == "discovery":
            names += " scope records"
        ids = records(doc[layer], names)
        check(evidence.isdisjoint(ids), "overlapping evidence")
        evidence.update(ids)
        for row in doc[layer]:
            check(type(row["round"]) is int and row["round"] in (1, 2, 3)
                  and words(row["source"]) and words(row["fact"]), "invalid exhibit")
            if layer == "discovery":
                check(isinstance(row["scope"], dict) and isinstance(row["records"], list)
                      and all(isinstance(x, dict) for x in row["records"]), "invalid observations")
                for x in row["records"]:
                    if "system" in x:
                        check(x["system"] in systems, "invalid system reference")
    questions = doc["questions"]
    records(questions, "id stage level prompt")
    check(tuple(q["stage"] for q in questions) == STAGES, "wrong stage order")
    for q in questions:
        check(q["level"] in LEVELS and words(q["prompt"]), "invalid question")
    check({q["level"] for q in questions} == set(LEVELS), "missing level")


def visible(doc, level):
    layers = ["discovery"] if level == "discovery" else ["discovery", "business"]
    return {row["id"] for layer in layers for row in doc[layer]}


def validate_key(doc, key):
    check(isinstance(key, dict) and set(key) == {q["id"] for q in doc["questions"]},
          "question and answer ids differ")
    for q in doc["questions"]:
        a = key[q["id"]]
        fields(a, "answer codes evidence explanation")
        check(isinstance(a["codes"], dict) and "other" in a["codes"]
              and all(identifier(k) and words(v) for k, v in a["codes"].items()),
              "invalid coding guide")
        check(a["answer"] in a["codes"] and a["answer"] != "other" and words(a["explanation"]), "invalid answer")
        allowed = visible(doc, q["level"])
        sets = a["evidence"]
        check(isinstance(sets, list) and sets, "empty evidence alternatives")
        groups = set()
        for group in sets:
            check(unique(group, 1, identifier) and set(group) <= allowed,
                  "invalid or unavailable evidence in key")
            item = frozenset(group)
            check(item not in groups, "duplicate alternative")
            groups.add(item)


def case_docs(selected=None):
    docs = {}
    for path in sorted((ROOT / "cases").glob("*.json")):
        if selected is not None and path.stem != selected:
            continue
        doc = read_json(path)
        validate_case(doc)
        check(doc["id"] == path.stem, "case file and id differ")
        docs[doc["id"]] = doc
    check(docs, "case not found")
    return docs


def keys_for(docs):
    keys = {}
    for name, doc in docs.items():
        key = read_json(ROOT / "answers" / (name + ".json"))
        validate_key(doc, key)
        keys[name] = key
    return keys


def select(docs, level):
    return {(case, q["id"]): q for case, doc in docs.items()
            for q in doc["questions"] if level == "all" or q["level"] == level}


def view(doc, level):
    keep = {k: doc[k] for k in ("id", "title", "context", "systems", "discovery")}
    if level == "combined":
        keep["business"] = doc["business"]
    keep["questions"] = list(select({doc["id"]: doc}, level).values())
    return keep


def responses(stream, docs, questions, keys):
    rows = csv.reader(stream, strict=True)
    check(next(rows, None) == HEADER, "expected CSV header " + ",".join(HEADER))
    submitted = {}
    for index, row in enumerate(rows, 2):
        message = "CSV row " + str(index) + " "
        check(len(row) == len(HEADER), message + "needs four fields")
        case, question, answer, evidence = row
        pair = (case, question)
        check(pair in questions, message + "is outside the selected questions")
        check(pair not in submitted, message + "duplicates a response")
        q = questions[pair]
        refs = evidence.split()
        check(len(set(refs)) == len(refs), message + "has duplicate evidence")
        check(set(refs) <= visible(docs[case], q["level"]),
              message + "uses unavailable evidence")
        check(answer in keys[case][question]["codes"] or (answer == "" and not refs),
              message + "has an invalid answer or references without a choice")
        submitted[pair] = (answer, set(refs))
    return submitted


def evaluate(questions, keys, submitted):
    counts = Counter()
    by_stage = {s: Counter() for s in STAGES}
    by_level = {s: Counter() for s in LEVELS}
    by_case = {}
    results = []
    for (case, qid), q in questions.items():
        answer, refs = submitted.get((case, qid), ("", set()))
        target = keys[case][qid]
        if not answer:
            code = "missing"
        elif answer != target["answer"]:
            code = "wrong_decision"
        elif not any(refs == set(group) for group in target["evidence"]):
            code = "evidence_mismatch"
        else:
            code = "supported"
        for box in (counts, by_stage[q["stage"]], by_level[q["level"]],
                    by_case.setdefault(case, Counter())):
            box["total"] += 1
            box[code] += 1
        results.append(dict(case=case, question=qid, result=code))

    def report(box):
        return {k: box[k] for k in
                ("total", "supported", "evidence_mismatch", "wrong_decision", "missing")}

    def summary(block):
        return {k: report(box) for k, box in block.items() if box["total"]}

    return dict(counts=report(counts), stages=summary(by_stage),
                levels=summary(by_level), cases=summary(by_case), results=results)


def verify_files():
    manifest = read_json(ROOT / "manifest.json")
    fields(manifest, "edition files")
    files = manifest["files"]
    check(isinstance(files, list) and files, "empty manifest")
    known = set()
    for row in files:
        fields(row, "path sha256 origin license")
        name = row["path"]
        check(isinstance(name, str) and re.fullmatch(r"[A-Za-z0-9_./-]+", name)
              and not name.startswith("/") and ".." not in name.split("/")
              and name not in known and words(row["origin"]) and words(row["license"]),
              "invalid manifest entry")
        path = (ROOT / name).resolve()
        check(path.is_relative_to(ROOT) and path.is_file(), "missing local file " + name)
        check(hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"],
              "checksum mismatch for " + name)
        known.add(name)
    for directory in ("cases", "answers", "examples"):
        actual = {p.relative_to(ROOT).as_posix() for p in (ROOT / directory).iterdir()}
        check(actual == {x for x in known if x.startswith(directory + "/")},
              "unexpected or missing file in " + directory)
    for name in known:
        check(not (ROOT / name).is_symlink(), "unexpected symbolic link")
    return len(files)


def emit(value):
    print(json.dumps(value, ensure_ascii=False, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    cmds = parser.add_subparsers(dest="cmd", required=True)
    cmds.add_parser("validate", help="check packaged files, structure and references")
    show = cmds.add_parser("show", help="print a case at one evidence level")
    show.add_argument("case")
    show.add_argument("--level", choices=LEVELS, default="discovery")
    for cmd in ("template", "score"):
        p = cmds.add_parser(cmd)
        p.add_argument("--case")
        p.add_argument("--level", choices=LEVELS + ("all",), default="all")
        if cmd == "score":
            p.add_argument("csv", help="local response CSV")
    parser_output = cmds.add_parser("packet", help="export one evidence view without answers")
    parser_output.add_argument("--level", choices=LEVELS, required=True)
    parser_output.add_argument("--case")
    args = parser.parse_args()
    if args.cmd == "validate":
        files = verify_files()
        docs = case_docs()
        keys_for(docs)
        check(len(docs) == 32, "expected 32 institutions")
        check(set(docs) == {p.stem for p in (ROOT / "answers").glob("*.json")},
              "unexpected answer file")
        emit(dict(verified_files=files, cases=len(docs), questions=len(select(docs, "all"))))
        return
    docs = case_docs(args.case)
    if args.cmd == "packet":
        emit([view(doc, args.level) for doc in docs.values()])
        return
    if args.cmd == "show":
        emit(view(docs[args.case], args.level))
        return
    questions = select(docs, args.level)
    if args.cmd == "template":
        writer = csv.writer(sys.stdout, lineterminator="\n")
        writer.writerow(HEADER)
        for case, qid in questions:
            writer.writerow([case, qid, "", ""])
        return
    path = Path(args.csv)
    check(not args.csv.replace(chr(92), "/").startswith("//"),
          "a local path is required")
    check(path.is_file(), "a regular local CSV is required")
    keys = keys_for(docs)
    with path.open(encoding="utf-8-sig", newline="") as stream:
        answers = responses(stream, docs, questions, keys)
    emit(evaluate(questions, keys, answers))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8", newline="")
    try:
        main()
    except (OSError, ValueError, csv.Error) as error:
        sys.exit("Invalid input - " + str(error))
