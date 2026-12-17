# Recalculate a service chain

After a local run, use Node 24 to recalculate both rounds. From the repository root, pass the parent of the case directory. The third argument is optional.

```powershell
node review/recompute.mjs C02 ../document-run
node review/recompute.mjs C02 ../document-run ../document-evidence/receipt.json
```

The verifier reads the delivered input bytes, rebuilds each declared projection, checks the Ed25519 signature against the registered key, and runs the local processing modules in dependency order. It compares every result with the signed record. With a container receipt it also checks declared senders and routes, distinct container identities, the recorded delivery mode, both transaction hashes and the negative controls. It checks evidence inside a supplied receipt. It cannot see unrecorded traffic, attest to the runtime independently or detect a coordinated replacement of all trust anchors. Use a trusted source checkout and retain the original run manifest separately. The verifier imports code from the checkout only.

A physical transfer, a verified signature and a changed decision answer different questions. Altering one input might change a downstream decision, pass a field through unchanged, or affect only an intermediate routing record. No score is awarded for the number of links.

## What happens with contradictory records?

Run H01 and M04 under the same output root in separate case directories. Verify each case first. Then run

```powershell
python -I -B -X utf8 environments/launch.py accept H01 --out ../pair-run
python -I -B -X utf8 environments/launch.py accept M04 --out ../pair-run
node review/recompute.mjs H01 ../pair-run
node review/recompute.mjs M04 ../pair-run
node review/ambiguities.mjs ../pair-run
```

This offline experiment changes copies of the second-round data in memory. In H01 the local roster indexes one revision per session. Two conflicting revisions make the selected route depend on row order. Neither route proves a committed admission. In M04 replaying an identical offer produces two matching rows. Check the identity and metered quantity before counting two awards. The command asserts these two failure modes and also runs a separate single-writer control in an in-memory SQLite database. Conflicting revisions roll back as a batch. Replaying identical records commits one distinct award, while a different quantity under the same identity is rejected. This exercises a comparison policy in isolation. It makes no claim about concurrent writes or production settlement. Use a Node 24 build that includes node:sqlite.

This exercise intentionally exposes the limits of each application. It does not alter a signed run or adjudicate the fixed exhibits.

For separate counter journals and scoped third-party replies, see [optional experiments](../variants/README.md).
