import {incoming,stamp,done} from './ink.mjs';
const {ledger,lane,secret}=incoming();
const slips=ledger.rows.map(r=>stamp('statement',secret,{batch:ledger.batch,merchant:r.merchant,positive:r.send,carry:r.carry,deskState:lane}));
done({slips});
