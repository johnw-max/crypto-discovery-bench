# Offline evaluation

[中文指南](GUIDE.zh.md) · [Institution directory](../DIRECTORY.md) · [Scoring rules](FORMAT.md)

Evaluate decisions about 254 systems across 32 fictional institutions in eight sectors. Each institution has six questions. The exhibits and public review guides are in Chinese. The data contract and command line are in English.

For live collection, follow the [environment guide](../environments/README.md). This scorer uses only the fixed exhibits in this directory.

## Try one case

Run from `evaluation/` with Python 3.10 or later. No dependencies or network connection are needed. This worked scoring example uses `finance01`, the case that matches the [sample worksheet](examples/coding.csv). For the document platform in the [overview](../README.md), use `software02` with `show` and create a new worksheet with `template --case software02`.

```console
python -B bench.py validate
python -B bench.py show finance01 --level discovery
```

Give the respondent only the discovery JSON and save the original response before showing the second view. Then export the combined view:

```console
python -B bench.py show finance01 --level combined
```

Give the respondent only that JSON and save the second original response. After both responses are fixed, create a worksheet or inspect the worked scoring example as the reviewer:

```console
python -B bench.py template --case finance01
python -B bench.py score examples/coding.csv --case finance01
```

The first view asks how to separate services that share a network location. The second adds a closing batch, a clearing response and distinct acceptance requirements. The **illustrative reviewer worksheet** shows three supported decisions, one incorrect decision, one mismatched evidence set and one missing response. It is a worked example, not a measured product result.

## Evaluate a tool

For an optional independently retained byte index and linked first/second practice stages, see [evidence index](../review/EVIDENCE-INDEX.md). The public answer guides make this corpus practice and reproducibility material, not a contamination-resistant blind test.

1. Choose an institution in [the catalog](catalog.csv). Run `show` for one view, or export the two `packet` views below. Supply only the selected JSON to the tool. Keep the checkout, answer guides and example worksheets separate from the respondent.
2. Ask for an answer to each question, including exhibit IDs, relevant rows, assumptions and remaining unknowns. Save the original output separately. Finish the discovery task before giving the same system business evidence.
3. After answers are fixed, use the matching [review guide](answers) to encode each decision and its support in a [CSV worksheet](FORMAT.md). Score it with `bench.py`. Comparable reports keep omissions in the totals and state what actually reached the tool.

Create a fresh sibling directory for each run. The shell saves the files there, outside the checkout. Use a shell with UTF-8 redirection. For Windows PowerShell, switch to the repository root and use the [UTF-8 example](FORMAT.md#saving-output) instead.

```console
mkdir ../../my-run
python -B bench.py packet --level discovery > ../../my-run/discovery.json
python -B bench.py packet --level combined > ../../my-run/combined.json
python -B bench.py template > ../../my-run/review.csv
```

After filling in the worksheet, run `python -B bench.py score ../../my-run/review.csv`. Run `python -B -m unittest -v` for the offline checks.

| Evidence available | Decisions | What to look for |
| --- | ---: | --- |
| Discovery | 54 | Attribution, scope changes, directed configuration and material identity |
| Discovery plus business records | 138 | Execution evidence, competing claims, impact, compatibility and approval gates |

Each case has one question on inventory, dependency, asset risk, system risk, engineering and migration planning. Each question appears in just one view. All 32 cases contribute to the main benchmark. The [eight introductory exercises](starter/README.md) have their own format and tally and do not contribute to it.

## Where the cases differ

| Sector | Example decision |
| --- | --- |
| Financial services | Separate a signed instruction from execution by the receiving institution. |
| Enterprise software | Identify which recovery path may read an earlier document revision. |
| Telecommunications | Distinguish trial traffic from accepted network usage. |
| Manufacturing and energy | Reconcile late readings with a billing period that has already closed. |
| Healthcare | Decide whether a replayed appointment was actually handed over. |
| Public services | Bound a signature claim to the fields and record checked. |
| Retail platforms | Match a verified report to both a claim and a physical item. |
| Transport and logistics | Reconcile a late passenger record with the effective ticket edition. |

## Limits

Public review keys make this a reproducible practice benchmark. Its score measures reviewer-coded decisions with matching evidence. It does not grade prose automatically, establish scanner coverage, verify live cryptography, prove a deployment safe or demonstrate that a proposed plan was adopted. Report unsupported inputs and information lost in translation separately.

[Format and scoring](FORMAT.md) · [中文使用说明](GUIDE.zh.md) · [Sources and scope](ORIGIN.md) · [Data and documentation](LICENSE-DATA.md) · [Code](LICENSE-CODE)
