import {publicSet,writeOnce} from './record.mjs';
import {readFileSync} from 'node:fs';
export function respond({round},ctx){
 const entries=publicSet('r'+round);
 const desk=JSON.parse(readFileSync('scope.json')).desktop;
 const local=writeOnce('cache-'+round+'.json',{desk,entries});
 return ctx.sign({round,desk,entries,local})
}
