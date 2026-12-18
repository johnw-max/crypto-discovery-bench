import {requireValue} from './link.mjs';
/** Progress belongs to each individual station, including file-only reconciliation. */
export function sequence(db,table,stage,wire){
 const last=db.prepare('SELECT stage, wire FROM '+table+' ORDER BY stage DESC LIMIT 1').get();
 const previous=last?.stage??0;
 requireValue(Number.isSafeInteger(stage) && (stage===previous+1 ||
    (stage===previous && wire===last?.wire)), 'round-order');
}
