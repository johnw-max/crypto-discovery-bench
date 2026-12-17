import { readFile } from "node:fs/promises";
import { createHash, generateKeyPairSync, sign, verify } from "node:crypto";
import { Buffer } from "node:buffer";

export const equal = (a, b) => JSON.stringify(a) === JSON.stringify(b);
export const digest = value => createHash("sha256").update(JSON.stringify(value)).digest("hex");

const payload = (domain, body) => Buffer.from(JSON.stringify([domain, body]));

export function issueKey() {
  const keys = generateKeyPairSync("ed25519");
  return {
    publicKey: keys.publicKey.export({ type: "spki", format: "pem" }),
    envelope(domain, body) {
      return {
        body: structuredClone(body),
        signature: sign(null, payload(domain, body), keys.privateKey).toString("base64url"),
      };
    },
  };
}

export function verifies(domain, envelope, publicKey) {
  return verify(null, payload(domain, envelope.body), publicKey, Buffer.from(envelope.signature, "base64url"));
}

export async function loadInstitution(tag) {
  const institution = new URL("../environments/institutions/" + tag + "/", import.meta.url);
  const read = async (name) => JSON.parse(await readFile(new URL(name, institution), "utf8"));
  const [{ steps }, { nodes }, { publish }] = await Promise.all([
    read("flow.json"),
    read("services/graph.json"),
    import(new URL("publish.mjs", institution)),
  ]);
  const modules = await Promise.all(nodes.map(({ id }) => import(new URL("services/" + id + ".mjs", institution))));
  return {
    steps,
    publish,
    run(stage, document, context, index) {
      const nodesOut = {};
      for (const [i, node] of nodes.entries()) {
        const input = { stage };
        const candidate = { source: steps[stage - 1].input, context, document, index };
        for (const key of node.inputs) input[key] = candidate[key];
        if (node.data) input.local = node.data[stage - 1];
        const parents = Object.fromEntries(node.parents.map(id => [id, nodesOut[id]]));
        nodesOut[node.id] = modules[i].process(structuredClone(input), structuredClone(parents));
      }
      return { output: nodesOut[nodes.at(-1).id], nodes: nodesOut };
    },
  };
}

export function crc64(bytes, reflectedPolynomial) {
  const mask = (1n << 64n) - 1n;
  let value = mask;
  for (const octet of bytes) {
    value ^= BigInt(octet);
    for (let bit = 0; bit < 8; bit++) {
      value = (value >> 1n) ^ ((value & 1n) ? reflectedPolynomial : 0n);
    }
  }
  return (value ^ mask).toString(16).padStart(16, "0");
}
