import { createHash } from "node:crypto";
import { Buffer } from "node:buffer";

export function process({index},{ "dispatch-pass": p }) {
  const seconds = Math.floor(Date.parse(p.expires)/1000);
  const header = Buffer.alloc(14);
  header.writeBigUInt64BE(BigInt(Math.floor(seconds/86400)),0);
  header.writeUInt32BE(seconds%86400,8);
  header.writeUInt16BE(p.serial,12);
  const ids = [p.library,p.item,p.pass].map(v=>Buffer.from(v));
  const frame = Buffer.concat([header,...ids.flatMap(v=>[Buffer.from([v.length]),v])]);
  const digest = createHash("sha512-256").update(frame).digest("hex");
  return {expiryDay:p.expires.slice(0,10),indexMatches:digest===index.transfer_sha512_256 && index.second_within_day===seconds%86400};
}
