# Crypto Discovery Benchmark — Introductory exercises

Can your tool tell which service actually relies on a signing profile, what breaks if it changes, and when a migration needs to stop? Test it on eight fictional environments with 72 evidence-backed questions. The input starts at simulated discovery results. No scanner or live target is involved.

## Worked example for reviewers

From this directory, use Python 3.10 or newer. No installation or network access is needed. The sample worksheet is for reviewers only. To give a respondent an unseen attempt, provide only the selected JSON view, without the sample worksheet or answer keys.

```console
python -B bench.py validate
python -B bench.py show case01
python -B bench.py score examples/attempt.csv --case case01 --level discovery
```

The example earns **2 supported answers out of 4**. One choice lacks its evidence and one question is blank. Look at the individual results after the counts.

### Try a case

The exhibition cue case concerns whether a staged software update is ready for an audience tour. Discovery records describe the observed load state; the combined view adds schedule and release conditions.

```console
python -B bench.py show case01 --level discovery
python -B bench.py template --case case01 --level discovery
```

Give the respondent only the discovery JSON. Copy the template into a local UTF-8 CSV, finish the discovery review and preserve the original response before sharing the combined view. Then run:

```console
python -B bench.py show case01 --level combined
python -B bench.py template --case case01 --level combined
```

Use the same case and level flags for the template and scorer. For a full run, omit both flags from the template and scorer. The commands print to standard output and leave your files alone.

The raw case files below are for catalog browsing by reviewers; they contain both views. Use `show` rather than passing a raw case to the respondent.

| Practice cases | What changes the decision |
|---|---|
| [Exhibition cues](cases/case01.json) · [Seed catalogue](cases/case02.json) | Partial rehearsal, offline editions |
| [Rehearsal rooms](cases/case03.json) · [Sky archive](cases/case04.json) | Scheduling and rebuild boundaries |
| [Indoor captions](cases/case05.json) · [Weave patterns](cases/case06.json) | Selector timing, signed file coverage |
| [Tool library](cases/case07.json) · [Imagery desk](cases/case08.json) | Receipt roles, authority after a handover |

## Submit a decision with its evidence

```csv
case,question,answer,evidence
```

Use one row per question. Choose a listed option and separate evidence IDs with spaces. The option `unknown` is a decision that also needs evidence. A blank answer counts as missing. References must come from the selected case and the level of the question.

The scorer awards one point for a correct choice and an exact match to any published evidence set, ignoring order. It reports missing evidence, wrong choices and unanswered questions separately. An extra citation can turn an otherwise correct response into an evidence mismatch. A valid submission can score zero. A malformed submission exits with an error. See the [format and scoring guide](FORMAT.md), [sample response](examples/attempt.csv) and [public answer keys](answers/).

## What this measures

Each environment includes inventory, dependency direction or scope, asset risk, system impact and migration planning. Compare the two levels separately. Discovery questions allow only the first layer. Combined questions also use operator records and business constraints. Use separate sessions if a reader may remember later evidence.

These are public practice data. Raw case files contain both layers and the answer keys are available in the same repository. Use `show` to present a single level to a reader without repository access. The score measures agreement with the published decisions and citation sets. It cannot establish generalization, detect every sound alternative argument, verify live cryptography or certify a migration.

Run `python -B -m unittest -v` for offline contract tests. [Provenance and licensing](ORIGIN.md) · [Checksums](manifest.json)
