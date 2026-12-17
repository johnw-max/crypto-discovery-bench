# Linux container runner

Use this runner to replay the documents and signed packets from a Windows launch in a fresh, isolated Linux topology. It builds a fresh Linux environment with independent role containers, local files, normal TLS services, and signed application traffic. An optional collector result is retained as a source observation boundary. A Windows launch with no collector has the explicit state `not-collected`.

Requires Python 3.11 or later and a trusted local Go toolchain. Running a prepared institution requires a local Linux Docker engine. Preparation and verification do not need Docker. Builds have no dependency downloads, and Docker imports locally built scratch filesystems. The runner never pulls images or publishes ports.

## Prepare a case

Keep `containers` beside `environments` in the clean checkout. First run the Windows launcher from `environments` as described there. Use its fresh output directory as `$Observed`. Run the following from the repository root with a local Linux engine. Use the C02 output from the root quick start and adjust the context for your own local engine.

```powershell
$Observed = '../document-run'
$Go = (Get-Command go -CommandType Application).Source
$Prepared = '../document-build'
$Evidence = '../document-evidence'
$LocalDockerContext = 'desktop-linux'
python -B containers/containers.py prepare --case C02 --root environments --observed $Observed --go $Go --out $Prepared
python -B containers/containers.py verify --case C02 --prepared $Prepared
python -B containers/containers.py run --case C02 --prepared $Prepared --out $Evidence --context $LocalDockerContext
```

Set `$Go` to a trusted local Go executable and use a fresh output path for each command. `--arch amd64` is the default. Use `--arch arm64` for a local Linux arm64 engine. Add `--docker` with the local Docker CLI path if Docker is not on PATH. The engine context must use a local Unix socket or a local Docker Desktop named pipe.

`prepare` is the prepare-only operation. With `--case all`, it builds all 32 cases in one batch using one shared Go cache. The output includes one child directory per case. Select one prepared case or use `run --case all`; batch execution records individual failures while continuing with the remaining cases. To clear an interrupted execution, point `stop --out` to the evidence directory and provide the same context.

## What to compare

Within each run compare the negotiated service identity and the bytes actually delivered. Across runs compare document digests, receiver index output and the decision reached on each control. For a missing or unknown service name, record both a failed handshake and its original alert. The local and container TLS stacks can report different alerts for that same refusal. Keep scope gaps separate from a refused request. An omitted node has no eligible service or selected file in the observed scope.

## What the receipts show

- Each case has one dedicated internal bridge. The independent role containers run without elevated privileges, bind no host ports, and keep synthetic private keys in disposable memory-backed state. The file handoff uses the local file channel, even when the machine has a separate, normal TLS role.
- Business handoff verification uses the exact original two-round document bytes, a verified peer and a detached Ed25519 signature obtained with the transferred bytes. The receiver runs the Go executable built for that case. It retains wrong-round and modified-signature controls.
- Estate nodes read back the five deployed source trees and selected file bytes and report active, closed, and scoped absent listeners. Scope entries without supporting files or endpoint evidence are reported without creating placeholder nodes. The node checks DER and PEM identity, issuer signature, stored SSH pins and cross-node key reuse from installed bytes. An issuer signature check covers the stated key relationship only. It does not check validity time or revocation. The PKCS#12 store remains in the Windows run. Copied source files are for inspection and do not run as services.
- On cases with separate archive channels, the two names share a single retained listener. The client checks host-name and certificate pins, fresh local TLS/route evidence, cache versus backend delivery, the exact signed packet, and its separately pinned archive authority. Each authority pin is matched to its sealed public DER bytes. The signed archive context is verified after receipt. A change in source certificate equality is represented with freshly generated certificates and preserves known equality relationships. Missing collector observation is recorded separately from a running service's successful response.
- Container, network, and image cleanup is scoped to the current run. The imported image IDs and unique tags are inspected after cleanup. Prepared image files and runtime receipts remain in the requested output paths.

This runner does not use a collector, execute previously built executables, or invoke a model. Windows-only DLL execution, private keys, original signing secrets, virtual HSM claims, and operating-system-specific runtime capture are outside its Linux evidence. The encrypted archive's signature and envelope context can be checked without decrypting its contents. The containers directory contains only source and instructions. The sibling evaluation directory includes fictional data and public scoring guides. Keep prepared artifacts, runtime receipts, and any private grading material outside the source tree.

## Signed service graph

Where an institution declares `services/graph.json`, preparation checks the original published repository files, source host scope, and independently sealed Ed25519 keys and transaction bytes. Each complete eight-service round is verified using a host-native Go checker before the Linux bundle is accepted. The original standalone handoff, archive channels and ordinary node checks use the same entrypoints.

A service runs in the container of its own source host, including hosts whose names contain hyphens or digits. A host can contain multiple separate source repositories. Their exact files are listed in the node readback. Declared TLS services serve the original signed transaction on the internal bridge after all their upstream transactions pass signature and parent-digest checks. Declared file services use a local file handoff and verify that their scoped port refuses connections. An independent role reads the graph's final output, and the receipt ties each successful delivery to a producer's served count. Scoped listeners are removed after their round, followed by the case-owned containers, network, and image IDs.

This exercises actual Linux transport, declared service dependencies and receipt verification. It does not recompute the Windows JavaScript business record. Published files and service setup are independently bound to the observed source. Free-form material outside the declared repositories or observations does not cause a host to be created.


## Observe the live checkpoints

Add `--pause` to a single-case run to keep the current round open after the transfers and before the per-round listeners close. At the first READY type `next`, then at the second type `finish`. An unexpected line or closed input stops the exercise and triggers cleanup. The default run advances automatically. The flag never publishes a port or launches a collector. A checkpoint and its acknowledgement establish availability for inspection, not evidence of an external collection.

Use the current case and round only. A source hostname that would collide with a different role's routing alias gets a separate local hostname. The container receipt preserves both `sourceHostname` and `hostname`. Keep full receipts with the organizer. The [review tool](../review/README.md) compares the transferred transactions with a fresh calculation from the corresponding local run.
