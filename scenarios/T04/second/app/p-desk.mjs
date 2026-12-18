import {DatabaseSync} from 'node:sqlite';
import {sequence} from './sequence.mjs';
import {readFileSync as read} from 'node:fs';
import {serve,verifyOffer,openTicket,requireValue,checkIndex} from './link.mjs';
const config=JSON.parse(read('holder.json'));
const issuer=read('origin.pem'),receiver=read('receiver.pem');
const db=new DatabaseSync('holding.db');
db.exec('CREATE TABLE IF NOT EXISTS holdings(lane TEXT,id TEXT, epoch INTEGER NOT NULL, state TEXT, PRIMARY KEY(lane,id)); CREATE TABLE IF NOT EXISTS handovers(stage INTEGER, wire TEXT, decision TEXT, PRIMARY KEY(stage,wire));');
db.prepare('INSERT OR IGNORE INTO holdings VALUES(?,?,?,?)').run(config.lane,config.session,config.epoch,'retained');
serve('holder',({packet,index,stage,ticket})=>{
 const doc=verifyOffer(packet,issuer,stage,config.origin);
 const token=checkIndex(doc,index);
 const {offer,wire,context_reference:context}=doc;
 sequence(db,'handovers',stage,wire);
 const holding=db.prepare('SELECT * FROM holdings WHERE lane=? AND id=?').get(offer.lane,offer.session);
 requireValue(holding && holding.epoch===offer.epoch && doc.source_retained===true,'unheld');
 const receipt=openTicket(ticket,receiver,'receiver',doc);
 requireValue(receipt.token===token,'token-binding');
 requireValue(receipt.decision===(receipt.local===offer.epoch?'accepted-context':'hold-generation'),'reply-inconsistent');
 const result=db.prepare('INSERT OR IGNORE INTO handovers VALUES(?,?,?)').run(stage,wire,receipt.decision);
 // The source stays live. A context receipt alone never authorizes retirement.
 return {stage,context,wire,status:holding.state,receiver:receipt.decision,duplicate:!result.changes};
});
