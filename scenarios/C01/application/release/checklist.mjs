import {bytes,hash,pem,payload,release,send,stamp,requireIt} from './basis.mjs'
const {ticket,edition}=payload()
const artifact=release(edition,pem('K-OLD.crt'),pem('witness.crt'))
requireIt(artifact.product===ticket.product&&artifact.chain===ticket.trustedChain&&ticket.witnesses.includes(artifact.witness),'unrecognized original')
send({purpose:'recovery-index',manifest:ticket.manifest,product:artifact.product,chain:artifact.chain,witness:artifact.witness,time:stamp(),
 files:{artifact:hash(bytes(artifact)),original:hash(Buffer.from(edition.file.sig,'base64')),timestamp:hash(bytes(edition.stamp))}})
