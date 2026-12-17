// The archive publishes a narrowly scoped row from an already recorded handoff.
// Nothing in this module reads a machine credential or accepts a URL.
import {
  createCipheriv, createHash, createHmac, createPrivateKey, createPublicKey,
  hkdfSync, pbkdf2Sync, randomBytes, sign, verify, constants
} from "node:crypto"
import {readFileSync} from "node:fs"

const config = JSON.parse(readFileSync(new URL("./channels.json",import.meta.url)))
const command = JSON.parse(readFileSync(0,"utf8"))
const toB64 = value => value.toString("base64")
const digest = value => createHash("sha256").update(value).digest("hex")

function parseInput(text) {
  const packet = JSON.parse(text)
  if (typeof packet !== "object" || !packet || Array.isArray(packet)) {
    throw new Error("a record is required")
  }
  return packet
}

function project(channel) {
  const incoming = channel.source === "outgoing"
  const bytes = Buffer.from(incoming ? command.outgoing : command.received,"base64")
  const original = parseInput(bytes)
  if (incoming && original.stage !== command.round) throw new Error("publication round")
  const body = incoming ? original.document : original
  if (!Object.hasOwn(body,channel.field)) throw new Error("missing specified field")
  const value = body[channel.field]
  // Retain an explicit null and distinguish an empty array from a missing record.
  const shape = value === null ? "null" : Array.isArray(value) ? "list" : typeof value
  return {
    service:channel.name, channel:channel.source, stage:command.round,
    field:channel.field, shape, value, document:digest(bytes)
  }
}

function issuer(channel) {
  const algorithm = channel.method
  const privateKey = createPrivateKey(command.identities[channel.name])
  const publicKey = createPublicKey(privateKey)
  const pair = {publicKey,privateKey}
  const expectedType = {ed:"ed25519",rsa:"rsa",ec:"ec"}[algorithm]
  if (publicKey.asymmetricKeyType !== expectedType) throw new Error("unregistered key type")
  if (algorithm === "rsa") {
    if (publicKey.asymmetricKeyDetails.modulusLength !== 2048) throw new Error("unsupported issuer size")
    const padding = constants.RSA_PKCS1_PSS_PADDING
    return {pair,md:"sha256",options:{padding,saltLength:32}}
  }
  if (algorithm === "ec") {
    return {
      pair,
      md:"sha256",options:{dsaEncoding:"der"}
    }
  }
  if (algorithm === "ed") {
    return {pair,md:null,options:{}}
  }
  throw new Error("unsupported certificate profile")
}

function derive(salt,master,context) {
  switch (config.derive) {
    case "pbkdf2":
      return pbkdf2Sync(master,salt,120000,32,"sha256")
    case "hkdf":
      return Buffer.from(hkdfSync("sha256",master,salt,context,32))
    default:
      throw new Error("unknown key recipe")
  }
}

function envelope(channel) {
  const record = project(channel)
  const algorithm = channel.method
  const {pair,md,options} = issuer(channel)
  const pub = pair.publicKey.export({type:"spki",format:"der"})
  const data = Buffer.from(JSON.stringify(record))
  const context = Buffer.from(JSON.stringify([
    record.service,record.stage,record.channel,record.field,algorithm,config.derive,digest(pub)
  ]))
  const salt = randomBytes(16)
  const master = randomBytes(32)
  const iv = randomBytes(12)
  const key = derive(salt,master,context)
  const cipher = createCipheriv("aes-256-gcm",key,iv)
  cipher.setAAD(context)
  const sealed = Buffer.concat([cipher.update(data),cipher.final(),cipher.getAuthTag()])
  const body = Buffer.concat([context,salt,iv,sealed])
  const signature = sign(md,body,{key:pair.privateKey,...options})
  if (!verify(md,body,{key:pair.publicKey,...options},signature)) throw new Error("local signature")
  const proofKey = randomBytes(32)
  const proof = createHmac("sha384",proofKey).update(data).digest("hex")
  const packet = {
    algorithm,kdf:config.derive,context:toB64(context),
    salt:toB64(salt),iv:toB64(iv),sealed:toB64(sealed),
    signature:toB64(signature),publicKey:toB64(pub)
  }
  // These two values only cross the local private pipe. They are never exported to disk.
  const handover = {master:toB64(master),proofKey:toB64(proofKey)}
  key.fill(0)
  master.fill(0)
  proofKey.fill(0)
  return {packet,handover,proof,digest:digest(data),record}
}

if (![1,2].includes(command.round)) throw new Error("invalid transfer")
if (config.channels.length !== 2) throw new Error("missing receiver")
const results = config.channels.map(envelope)
process.stdout.write(JSON.stringify(results))
