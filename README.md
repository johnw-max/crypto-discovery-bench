# Crypto Discovery Benchmark

Can a tool distinguish a shared certificate from a shared signing authority? Can it explain which service depends on another, what could fail, and which change can proceed?

**32 fictional institutions · 8 sectors · 254 systems · 192 open questions.** Start with simulated discovery results. Add business records for a second set of decisions. The cases and review guides are in Chinese. The command line and data contract use English.

Choose one of two entry points for the same institutions.

| Goal | Start here | Requirements |
| --- | --- | --- |
| Generate source files, binaries, certificates and local services for your own collector | [Institution Lab v5](lab-v5/README.md) · [Case IDs and scope](ORIGIN.md#institution-lab-v5) | Windows x64 and the local tools below |
| Evaluate decisions against prepared evidence and public scoring guides | [Offline benchmark, edition 2](#try-one-case) | Python 3.10+ |

## Run the local lab

Use Python 3.14, Node 24.19, OpenSSL 3.5.7 and the pinned Windows Go 1.26.8 build. Some institutions also need Zig 0.14.1. See the [toolchain checks](lab-v5/build_local.py). From the repository root, try the document platform in a new output directory.

~~~powershell
python -I -B -X utf8 lab-v5/launch.py list
python -I -B -X utf8 lab-v5/launch.py accept C02 --out ../lab-run
python -I -B -X utf8 lab-v5/launch.py verify C02 --out ../lab-run
~~~

Each run builds synthetic programs locally, generates temporary test credentials and records two rounds. For interactive collection, use the [start and reset instructions](lab-v5/README.md) and only the declared loopback endpoints and fixture directories. Keep runtime files outside this repository. The lab verifies its own evidence. Bring your own collector. The offline score below applies to the prepared case packets only.

## Try one case

Run from this folder with Python 3.10 or later. No installation or network connection is needed.

```console
python -B bench.py validate
python -B bench.py show finance01 --level discovery
python -B bench.py show finance01 --level combined
python -B bench.py score examples/coding.csv --case finance01
```

The first view asks how to separate services that share a network location. The second adds a closing batch, a clearing response and distinct acceptance requirements. The example is an **illustrative reviewer worksheet** with three supported decisions, one incorrect decision, one mismatched evidence set and one missing response. It contains no product results.

## Evaluate a tool

1. Choose an institution in [the catalog](catalog.csv). Run `show` for one view, or export the two `packet` views below. Supply only the selected JSON to the tool. Keep the review guide away from it.
2. Ask for an answer to each question, including exhibit IDs, relevant rows, assumptions and remaining unknowns. Save the original output separately. Finish the discovery task before giving the same system business evidence.
3. After answers are fixed, use the matching [review guide](answers) to encode each decision and its support in a [CSV worksheet](FORMAT.md). Score it with `bench.py`. Comparable reports keep omissions in the totals and state what actually reached the tool.

Create a fresh sibling directory for each run. The shell saves the files there, outside the checkout. Use a shell with UTF-8 redirection. For Windows PowerShell use the [UTF-8 example](FORMAT.md#saving-output).

```console
mkdir ../my-run
python -B bench.py packet --level discovery > ../my-run/discovery.json
python -B bench.py packet --level combined > ../my-run/combined.json
python -B bench.py template > ../my-run/review.csv
```

After filling in the worksheet, run `python -B bench.py score ../my-run/review.csv`. Run `python -B -m unittest -v` for the offline checks.

| Evidence available | Decisions | What to look for |
| --- | ---: | --- |
| Discovery | 54 | Attribution, scope changes, directed configuration and material identity |
| Discovery plus business records | 138 | Execution evidence, competing claims, impact, compatibility and approval gates |

Each case has one question on inventory, dependency, asset risk, system risk, engineering and migration planning. The two views partition these six questions. All 32 cases contribute to the main benchmark. The [eight introductory exercises](starter/README.md) have their own format and tally and do not contribute to it.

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
