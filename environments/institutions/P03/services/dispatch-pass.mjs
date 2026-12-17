export function process({document}) {
  const [item,pass,serial,library,expires] = document.handoff;
  return {item,pass,serial,library,expires,ref:document.passRef};
}
