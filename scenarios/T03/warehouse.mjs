export function run({capture,confirmations}){
 const seen=new Set(confirmations);
 const rows=capture.result.map(r=>({...r,signed:r.linked&&seen.has(r.key)}));
 return {rows,other:[...seen].filter(key=>!rows.some(r=>r.key===key))};
}
