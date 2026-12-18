import {load,clock,need} from '../protocol.mjs';
export function processMessage(msg,{sign}){
 const grant=load('window.json');
 need(clock(grant.from)<clock(grant.until),'window-order');
 return sign({purpose:'tenant-delegation',grant})
}
