# Data and scoring

## Reading a case

Each UTF-8 file in `cases/` contains a case ID, title, context, system register, two evidence arrays and questions. Systems have a local ID, a name and one or more functions. Each evidence row has an ID, a round, a source and a fact. Rounds order observations. A later observation supersedes an earlier one only within the scope it actually covers. Names and IDs have no meaning outside a case.

| View | Evidence available | Questions included |
|---|---|---|
| discovery | Context, systems and discovery records | First layer only |
| combined | The same material plus business records | Second layer only |
| all | Each question retains its own evidence restrictions | Both layers for templates and scoring |

A raw case file contains both layers. For a controlled evaluation, give the reader only the output of `python -B bench.py show case02 --level discovery`. Collect a response before showing the combined view. Never give a reader the answer directory for an unseen attempt. No access control is provided by the tool.

A prompt may ask about a specific round or a counterfactual. Apply stated assumptions only to that question. A missing observation cannot establish removal. A configuration entry, an observed use and an approved change are distinct claims. Use the facts and rules in the case. If those facts cannot decide between alternatives, select `unknown` with the records that expose the gap.

## Five stages

The two levels use different mixes of stages. Do not treat the difference between their overall scores as an effect of more evidence. For a closer comparison, match identical prompts within a case. Some pairs change the permitted conclusion, some stay unresolved and others remain supported. Missing information is more frequent in discovery. The paired wording can provide a clue if both views are given at once.

| Field | Decision |
|---|---|
| inventory | Identify what was observed, replaced or left unexamined |
| dependency | Identify the consuming function, source and scope of a relationship |
| asset_risk | Distinguish the role or coverage of an individual asset |
| system_risk | Trace the business consequence for a service or function |
| planning | Choose an allowed next step, gate or fallback |

## CSV and results

The exact header is `case,question,answer,evidence`. Match option strings exactly. Evidence is a whitespace-separated list of distinct local IDs. A blank choice needs a blank evidence field. Omitted rows and blank choices stay in the selected denominator. Duplicate rows, repeated evidence, malformed records, invalid choices and out-of-scope references stop grading. Files are read as UTF-8 with an optional byte order mark.

The score output is JSON, with overall counts, breakdowns by stage, level and case, and individual decisions. Each question has exactly one result.

| Result | Meaning |
|---|---|
| supported | Choice matches and the citation set equals one accepted set |
| evidence_mismatch | Choice matches but the references are incomplete, different or excessive |
| wrong_choice | Choice differs |
| missing | No decision |

Divide supported by total for strict agreement. For choice agreement, add supported and evidence_mismatch before dividing. Compare results on the same selection. Cases contain different numbers of questions. For an equal-case average, average the case fractions separately. A valid score exits with status 0 regardless of accuracy. A format error exits nonzero.

Each public answer file maps question IDs to an answer, a list of alternative evidence sets and an explanation. IDs inside a set are jointly required. Explanations are for review, not text matching. A plausible unlisted citation set may need human review. Record such disputes separately and keep the original score.

`validate` checks local structural consistency, question coverage, evidence visibility and published file digests. The manifest excludes its own digest. The checks do not authenticate a download or prove a business assertion. No command performs network discovery, cryptographic operations on live material or automatic deployment.
