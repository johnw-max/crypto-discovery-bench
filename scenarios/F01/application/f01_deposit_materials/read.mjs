import { readFileSync } from "node:fs";
import { resolve } from "node:path";
const snapshot = JSON.parse(readFileSync(resolve(process.argv[2]), "utf8"));
if (snapshot.role !== 'acquired-bank-deposit-book' || !Number.isSafeInteger(snapshot.balance_cents)) throw Error("invalid retained book");
console.log(JSON.stringify({role:"acquired-bank-balance-reader",mode:"retained-read-only",snapshot:snapshot.snapshot,balance_cents:snapshot.balance_cents}));
