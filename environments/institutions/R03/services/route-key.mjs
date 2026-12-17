import {createHash} from "node:crypto";
import {Buffer} from "node:buffer";
export function process({index},{"route-move":p}) {
  const {order,origin_reservation:origin,release}=p.move;
  const included=release!==null;
  const query="order="+order+"&origin="+origin+(included?"&release="+release:"");
  const bytes=Buffer.from(query);let a=1,b=0;for(const v of bytes){a=(a+v)%65521;b=(b+a)%65521;}
  return {valid:bytes.toString("base64url")===index.route_key && included===index.receipt_supplied &&
    index.field_count===(included?3:2) && (b*65536+a).toString(16).padStart(8,"0")===index.route_adler32 &&
    createHash("sha256").update(JSON.stringify(p.move)).digest("hex")===p.token};
}
