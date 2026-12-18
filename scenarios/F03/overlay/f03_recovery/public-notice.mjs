import {readFileSync} from 'node:fs';
const input=JSON.parse(readFileSync(0,'utf8'));
if(input.name!=='n898'||!['no-public-endpoint-in-scope','public-notice-only'].includes(input.state)) process.exit(3);
process.stdout.write(JSON.stringify({stage:input.stage,name:input.name,state:input.state}));
