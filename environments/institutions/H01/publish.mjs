import { createHash } from "node:crypto";

export function publish(input) {
  const { campus, date, session, ticket, revision, reader, trustsIssuer } = input;
  const reference = createHash("sha256").update(JSON.stringify([campus, date, session, ticket, revision])).digest("hex");
  return { campus, date, session, ticket, revision, reader, trustsIssuer, reference };
}
