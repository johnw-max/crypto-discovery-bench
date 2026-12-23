# Evidence index / 独立证据索引

This small optional utility binds the exact bytes supplied to an independent reviewer. It is **not** a collector, a score, a signature, a trusted timestamp, or proof that the declared tool actually produced the result. It complements existing runtime receipts and the fixed assessment; it does not replace them.

这个可选工具只绑定独立评审者保存的证据字节，不替代运行回执、外部采集、人工判断或原固定评分。它不是签名、可信时间戳，也不能证明声明的工具身份或实际采集范围。

## 1. Record what reached the tool

Use a new, reviewer-controlled, local evidence directory outside the repository. Copy only the exact authorized evidence bytes needed for review, not whole run directories, credentials, raw private keys or answer guides. Keep separate source manifest, input as received, output as received and current scope/receipts (where applicable). The reviewer should capture the original output when the respondent completes the stage. Do not read or index live files that are still changing. The source release is an operator declaration; the index hashes the supplied manifest bytes and does not verify an entire checkout. The reviewer must establish that the manifest corresponds to a trusted release independently.

For a fixed discovery practice stage, create an explicit JSON specification (example, replace names with your own actual file paths):
```json
{
  "case": "finance01",
  "round": null,
  "profile": "fixed-discovery",
  "sourceRelease": "your-release-id",
  "metadata": {
    "collector": "example-tool",
    "collectorVersion": null,
    "model": null,
    "observedAt": "2026-01-01T12:00:00+00:00"
  },
  "artifacts": [
    {"id":"release","kind":"source","state":"present","path":"release-manifest.json"},
    {"id":"packet","kind":"input","state":"present","path":"discovery.json"},
    {"id":"reply","kind":"output","state":"present","path":"discovery-reply.txt"}
  ]
}
```
The metadata are declared, not authenticated; use null for unknown or not applicable and a timezone-bearing observation time if known. Use a consistent release and artifact ID for the same source across stages. Use an explicit missing row, for example:
```json
{"id":"reply","kind":"output","state":"missing","reason":"no response received"}
```

The profiles are `fixed-discovery` and `fixed-combined` (round null: these assessment views cover exhibit rounds), and `static-artifacts`, `network-observation`, `authorized-host`, `specialist` (observation round 1 or 2). For non-fixed profiles require a separate `scope` entry, for example the READY scope file or prepared scope and exact round. Source and output entries are required in every profile. Fixed, static-artifact and specialist profiles also require input entries. For the network and authorized-host profiles, the actual supplied scope itself may be the sole declared input; record additional input bytes (or missing-input reasons) when applicable. Optional kinds include receipt, review and other. Use each unique artifact path once; paths must be relative local POSIX-style paths with ASCII file-name components. Keep the live external collector receipt distinct from an internal runner receipt or static artifact verification. Do not reconnect using a retained historic READY snapshot.

固定题两阶段用 round:null，现场与静态范围按轮次1或2。来源和输出必须显式列出；固定题、静态材料及专项还须列出输入，非固定题须声明当轮范围文件。网络或主机采集若仅以所给范围为输入，可以只列范围；另有输入时应列出或标缺失。缺失写 missing 及原因，不补造。工具、模型和观察时间由操作者提供，未知填 null。避免把私钥、凭据、整个运行目录或答案指南交给外部被测者。

## 2. Seal before advancing and verify independently

```sh
python -B review/evidence_index.py seal --root /path/to/review-copy --spec /path/to/discovery-spec.json --out /path/to/discovery-index.json
python -B review/evidence_index.py verify --root /path/to/review-copy --index /path/to/discovery-index.json --expected-sha256 <reviewer-held-discovery-hash>
```

Keep the printed SHA-256 **independently**, outside the respondent's writable area, in a reviewer-owned record with access controls. Preserve the original bytes there as well. Computing the digest of a possibly modified index at verification time is not independent checking. The index is exclusively created (no overwrite), not immutable storage. A matching digest verifies only the bytes against the external record; a user able to replace both can defeat the check.

Before giving the combined fixed input, have the reviewer independently retain the discovery index and raw output. Seal the combined specification with the same case and source release/manifest IDs, profile `fixed-combined`, and the distinct combined inputs and output:
```sh
python -B review/evidence_index.py seal --root /path/to/review-copy --spec /path/to/combined-spec.json --out /path/to/combined-index.json --previous-index /path/to/discovery-index.json --previous-sha256 <reviewer-held-discovery-hash>
python -B review/evidence_index.py verify --root /path/to/review-copy --index /path/to/combined-index.json --expected-sha256 <reviewer-held-combined-hash> --previous-index /path/to/discovery-index.json --previous-sha256 <reviewer-held-discovery-hash>
```
The link checks the previous index digest, case, source declaration and source artifact identities. Verify the previous index against its retained original files separately. If a stand-alone combined exercise has no discovery record, explicitly use `--unlinked-combined-reason`; it remains incomplete for two-stage comparison. The utility cannot prove the chronological order of an external tool's observations. A trustworthy review process must actually withhold the combined evidence until the first response is preserved.

索引生成不覆盖旧文件。摘要须由独立评审者保存，不能只存在被测者可同时修改的目录。首轮固定题原答先保留再交第二阶段；第二阶段索引关联首轮摘要及相同来源。若只做第二阶段练习，显式说明缺失首轮，不能视为完整双阶段比较。索引不证明外部事件时间或身份。

## 3. Interpret results

- Seal reports indexed or incomplete; verify reports MATCH only when listed bytes match the independently supplied digest and the required stage reference is present. Missing entries or an unlinked combined stage yield INCOMPLETE (exit 1), mismatched/invalid evidence exits 2, and MATCH exits 0. MATCH means byte agreement, not a correct decision, verified provenance, full scan coverage or a passing scan. Metadata omissions are listed separately.
- Machine-check exact byte digests, distinct file/asset IDs, expected and independently measured TLS certificate fingerprints, explicit SNI/port/path, scope and coverage where the corresponding specialized verifier supports them. An evidence index does not perform those checks. Use the existing runtime and remote verifiers; retain their original receipts instead of rebuilding their result.
- Human review the actual decision, its time and direction, material evidence support, uncertainty, missing/excluded inputs, business authority and contradictions. Use the existing [fixed review contract](../evaluation/FORMAT.md). For comparative reports, two independent reviewers can encode the same frozen answers before seeing each other's coding, compare decisions and evidence agreements, and keep original strict results and separate adjudications. The answer guides are intentionally public; this is a reproducible practice corpus, not a contamination-resistant blind benchmark. A future genuinely held-out assessment would require separately controlled questions/answers and protocol; this index does not provide one.
- Preserve the existing 192-question score unchanged; never mix runtime verification counts, scanner findings and fixed-practice scores as one denominator. Report the presented, accepted, preserved, answered and verified stages plus failures separately.

机器可核的是字节、明确标识、独立实测指纹、范围和对应原始回执；业务责任、证据是否支持结论、时间/方向、未知及冲突仍需人工。公开固定题是可重复练习而非防污染盲测；如需横评，独立双评并保留原分歧及裁决，不改原评分规则。MATCH只证明所列字节匹配评审者保留的摘要，不等于外部工具正确或完整采集。

Run the small contract tests from `review/` with Python 3.10 or later: `python -B -m unittest test_evidence_index -v`.
