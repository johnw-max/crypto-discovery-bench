import {need,ref,journal} from './protocol.mjs';
import {readFileSync} from 'node:fs';
export function handle({round},ctx){
 const {opinion,day,edition}=JSON.parse(readFileSync('r'+round+'/instruction.json'));
 need(ctx.role==='guild'+edition,'wrong-signatory');
 const report=ctx.sign({round,edition,day,opinion,subject:ref(opinion)});
 return journal('originals',report)
}
