# Evidence and review contract

## What to deliver

`show CASE --level discovery` emits one UTF-8 JSON object. `packet --level discovery` emits an array of them. `--level combined` adds business exhibits and selects the second group of questions. The two groups are disjoint. Do not send a complete checkout or any answer key to a respondent.

| Field | Meaning |
| --- | --- |
| `id`, `title`, `context` | Local case identifier, institution type and opening context |
| `systems` | Ordered local IDs and functional names |
| `discovery` | Exhibits with `id`, `round`, `source`, `fact`, `scope` and `records` |
| `business` | Exhibits with `id`, `round`, `source` and `fact`. Present only in the combined view |
| `questions` | Each has `id`, `stage`, `level` and an open prompt. Choices and grading instructions are absent |

IDs have meaning only within one case. Number rows within each exhibit from 1. Read the exhibit text with the rows. A round is a delivery group. The time of one sample does not date every business record in that group. These are end-of-case decisions. Follow any explicit cutoffs in the case. Use the event time and stated scope for as-of reasoning.

## Discovery vocabulary

* `d01` is the original register. `d00` is a submitted correction after the first observations. Replace only listed fields, keeping their entire new list. An empty list in the correction clears the field. Earlier observations remain historical. A declaration can be inaccurate.
* A system may list `nodes`, `listeners`, `sources`, `equipment` and declared attributes. `owner_group` and `supply_group` support equality only. A name record connects an `alias` to a `node`. Empty or null attributes provide no affirmative claim.
* For a file observation, `scope.nodes` and `scope.areas` bound the inspection. `collector` is a local name token. For a session, `scope.contacts` gives the selected contacts. `sample_time` is the synthetic observation time. Lack of subsequent coverage is different from a successful recheck with a negative finding.
* `certificate` rows identify a public object by `material` and, where supplied, public-key equivalence by `key_ref`. Tokens stand for comparisons, never actual keys or hashes. Keep separate locations and purposes. A subject or serial label alone cannot prove identity or control.
* A `session` describes the reported protocol, exchange and outcome for that sample. A supported option is distinct from a negotiated one. No general availability may be inferred. Equipment rows give slot declarations and callers.
* `listener_policy`, `setting` and `forward` describe non-executable configuration. The item and line link related statements. A referenced item may be missing from the observed area. Never resolve a relative reference by row order. A local destination is relative to the source node. A configured direction alone cannot establish operational use.
* A row may have multiple plausible associations, an unresolved identity or an unsuccessful contact. Spell out which is observed, contradicted, missing or outside the available scope.

## Recording a decision

Each question is worth one supported decision. Preserve the respondent's answer and actual input before consulting `answers/CASE.json`. A reviewer matches the whole claim, including timing, direction, authority and uncertainty, to one of the question's local `codes`. An equivalent explanation is allowed. A response containing a material contradiction or an unsupported extension cannot earn the reference code. Use `other` for unmatched or conflicting conclusions. For an unanswered question, leave both the answer and evidence fields blank or omit the row. A supported finding of insufficient evidence is a decision, distinct from a missing response.

Review the supporting rows. Map only evidence actually cited or unambiguously identified to its exhibit IDs. The key lists sufficient reference sets. Normalize duplicate descriptions and irrelevant context away, without adding missing evidence. If a different combination genuinely proves the same result, keep it in a separate adjudication log for a second reviewer. The strict scorer will not silently accept it. Keep the original strict result and report any manual adjudication separately.

The worksheet is UTF-8 CSV. Its exact header is `case,question,answer,evidence`. A row is identified by case and question. The answer is the local review code, the evidence field is a space-separated set of IDs, and their order is irrelevant. Do not include file paths or raw output in these columns. See [the worked worksheet](examples/coding.csv).

| Outcome | Rule |
| --- | --- |
| `supported` | Code matches and cited set equals one allowed group |
| `wrong_decision` | Recognized code differs |
| `evidence_mismatch` | Code matches but no allowed group equals the submitted set |
| `missing` | No answer or omitted row |

The denominator is every question in the selected scope. Unknown IDs, duplicate rows or citations, bad codes, unavailable evidence and malformed CSV fail validation. Use the same `--case` and `--level` with `template` and `score`. The default is all 192. Counts by case, level and stage accompany the result. Divide supported by total within that scope. A supported code alone is insufficient.

For a product comparison keep a separate intake record with fields for presented, accepted, preserved, answered and verified. Record input faults, unsupported channels, dropped accepted records, unresolved facts and contradicted facts separately. Never subtract those failures from the end-to-end total. Predeclare any narrower diagnostic subset.

For comparison runs, preserve actual input/output bytes independently before scoring. The optional [evidence index](../review/EVIDENCE-INDEX.md) can bind a reviewer-held digest and link the discovery and combined practice stages. It does not authenticate collection or grade an answer. Two independent reviewers may encode the same frozen response before sharing results; retain their original strict scores, agreement/disagreement and any adjudications separately. The public answer corpus is not a contamination-resistant blind assessment.

## Saving output

Run this block from the **repository root**, one level above `evaluation/`. Use a new destination outside the checkout. The commands write UTF-8 text through PowerShell. Stop if the destination already exists to avoid overwriting a previous review.

```powershell
New-Item -ItemType Directory -Path ../my-run -ErrorAction Stop
$OutputEncoding = [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
python -B -X utf8 evaluation/bench.py packet --level discovery | Set-Content -Encoding utf8 -LiteralPath ../my-run/discovery.json
python -B -X utf8 evaluation/bench.py packet --level combined | Set-Content -Encoding utf8 -LiteralPath ../my-run/combined.json
python -B -X utf8 evaluation/bench.py template | Set-Content -Encoding utf8 -LiteralPath ../my-run/review.csv
```

Use a local working directory. The validation command checks the packaged file inventory and evidence references. The manifest covers files other than itself. Verify its digest against the release you intended to use before relying on it.
