export function process(_,p) {
  const key=JSON.stringify(p["case-relay"].key);
  return {confirmed:p["reply-desk"].replies.filter(r=>r.verified===true && JSON.stringify(r.key)===key).map(r=>r.status)};
}
