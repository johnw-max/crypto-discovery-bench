# Optional offline experiments

Run these commands from the package root with Node.js 24 or later.

```sh
node variants/retail-voucher.mjs
node variants/foreign-reply.mjs
```

Both commands use only Node.js built-ins and the packaged institution inputs and service modules. They generate ephemeral Ed25519 keys, print JSON to standard output, and exit with an error if a control fails. The public keys and signed synthetic records are included in the output. Private keys never leave memory.

- **Offline vouchers.** Two isolated counter ledgers each accept one sale for the same serial. Retrying the same sale is idempotent, and a different sale at the same counter is rejected. The signed counter journals feed the center service graph twice. Reversing only the center's arrival order changes which sale the center retains and which counter goes to reconciliation. The signed local journals remain intact. Center reconciliation establishes no ownership or payment entitlement.
- **Foreign roster replies.** The original two snapshots remain unresolved. Added scenarios introduce a correctly scoped synthetic reply, a valid signature for the wrong case, a valid signature from an issuer outside its authorized scope, a tampered reply, and two conflicting replies. The experiment verifies signatures before supplying a receipt to the packaged service graph. A transport confirmation does not establish eligibility.

The experiments add simulated records and independent key scopes. They run the packaged JavaScript graph in memory. They do not start services, collect live assets, or replace the original institution evidence.
