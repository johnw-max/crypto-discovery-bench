import {worker,authenticate,check,hash} from './proof.mjs';
worker(({permit,drawing,report,rows},ctx,id)=>{
 const p=authenticate(permit,'n746',ctx).licenses[report.line];
 check(drawing.sender===id && !!p && hash(drawing)===hash(p.drawing),'wrong instrument');
 const marks=[];
 for(const [tool,revision,piece,mark,rawUm] of rows){
   check(tool===report.line && revision===drawing.revision && piece===report.inspection,'wrong gauge ticket');
   check(Number(mark)===marks.length+1 && /^\d+$/.test(rawUm) && Number.isSafeInteger(+rawUm),'sample number');
   marks.push(Number(rawUm));
 }
 return {report,marks,revision:drawing.revision,permitHash:hash(permit)};
});
