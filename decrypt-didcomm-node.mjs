// decrypt-didcomm-node.mjs
// -----------------------------------------------------------------------------
// Desencripta el JWE que genera `encrypt-veramo.mjs` usando el motor
// didcomm-node (WASM de Rust).
//
// Flujo:
//   1. Lee el mensaje empaquetado (anoncrypt) desde un archivo JSON.
//   2. Resuelve el DID del receptor contra el resolver de LACChain y normaliza
//      su clave de acuerdo (X25519) a JsonWebKey2020.
//   3. Construye el secreto privado del receptor desde su clave privada.
//   4. Message.unpack -> mensaje en claro.
// -----------------------------------------------------------------------------

import { x25519 } from '@noble/curves/ed25519.js'
import { Message } from 'didcomm-node'
import { fileURLToPath } from 'node:url'
import { readFile } from 'node:fs/promises'
import config from './config.mjs'

// =============================================================================
// CONFIGURACIÓN (mismos datos que encrypt-veramo.mjs)
// =============================================================================
const DID_RESOLVER_URL = config.decryptDidcommNode.didResolverUrl
const RECIPIENT_DID = config.decryptDidcommNode.recipientDID
const RECIPIENT_ENCRYPTION_PRIVATE_KEY = config.decryptDidcommNode.recipientEncryptionPrivateKey
const PACKED_MESSAGE_FILE = config.decryptDidcommNode.packedMessageFile
// =============================================================================

// --- Helpers -----------------------------------------------------------------
const strip0x = (value) => (typeof value === 'string' ? value.replace(/^0x/i, '') : value)

function hexToBytes(hex) {
  let clean = strip0x(String(hex ?? '').trim())
  if (clean.length % 2 !== 0) clean = `0${clean}`
  const bytes = new Uint8Array(clean.length / 2)
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return bytes
}

function toBase64Url(bytes) {
  return Buffer.from(bytes).toString('base64url')
}

// --- Resolver DID (HTTP contra LACChain, normalizado para didcomm-node) -------
async function fetchDidDocument(did) {
  const base = DID_RESOLVER_URL.replace(/\/+$/, '')
  const response = await fetch(`${base}/${did}`)
  if (!response.ok) {
    throw new Error(`HTTP ${response.status} resolviendo ${did}`)
  }
  return response.json()
}

// Convierte una verificationMethod X25519 a JsonWebKey2020 (lo que espera el WASM).
function toX25519Jwk(vm, did) {
  if (vm.publicKeyJwk?.x) {
    return { id: vm.id, type: 'JsonWebKey2020', controller: did, publicKeyJwk: { kty: 'OKP', crv: 'X25519', x: vm.publicKeyJwk.x } }
  }
  if (vm.publicKeyHex) {
    return { id: vm.id, type: 'JsonWebKey2020', controller: did, publicKeyJwk: { kty: 'OKP', crv: 'X25519', x: toBase64Url(hexToBytes(vm.publicKeyHex)) } }
  }
  return null
}

// Deja un DID Document mínimo y limpio para DIDComm v2.
function normalizeDidDocument(doc) {
  const did = doc.id
  const keyAgreementIds = (doc.keyAgreement ?? []).map((k) => (typeof k === 'string' ? k : k.id))
  const x25519Vms = (doc.verificationMethod ?? [])
    .filter((vm) => keyAgreementIds.includes(vm.id))
    .map((vm) => toX25519Jwk(vm, did))
    .filter(Boolean)

  if (x25519Vms.length === 0) {
    throw new Error(`No se encontró clave de acuerdo X25519 en ${did}`)
  }
  const primary = x25519Vms[0]

  return {
    id: did,
    verificationMethod: [primary],
    authentication: [primary.id],
    assertionMethod: [primary.id],
    keyAgreement: [primary.id],
    service: Array.isArray(doc.service) ? doc.service : [],
  }
}

function createDidResolver() {
  return {
    resolve: async (did) => normalizeDidDocument(await fetchDidDocument(did)),
  }
}

// --- Resolver de secretos (clave privada del receptor) -----------------------
function createSecretsResolver(privateKeyHex) {
  const privBytes = hexToBytes(privateKeyHex)
  const x = toBase64Url(x25519.getPublicKey(privBytes))
  const d = toBase64Url(privBytes)

  return {
    get_secret: async (kid) => ({
      id: kid,
      type: 'JsonWebKey2020',
      privateKeyJwk: { kty: 'OKP', crv: 'X25519', x, d },
    }),
    find_secrets: async (kids) => kids,
  }
}

// --- Desencriptado -----------------------------------------------------------
async function decryptMessage(packedMessage) {
  const message = typeof packedMessage === 'string' ? packedMessage : JSON.stringify(packedMessage)
  const [unpacked] = await Message.unpack(
    message,
    createDidResolver(),
    createSecretsResolver(RECIPIENT_ENCRYPTION_PRIVATE_KEY),
    {},
  )
  return unpacked.as_value()
}

// --- main --------------------------------------------------------------------
async function main() {
  console.log(`[ decrypt ] receptor: ${RECIPIENT_DID}`)
  console.log(`[ decrypt ] leyendo: ${PACKED_MESSAGE_FILE}`)

  const packedMessage = JSON.parse(await readFile(PACKED_MESSAGE_FILE, 'utf8'))
  const decrypted = await decryptMessage(packedMessage)

  console.log('\n✅ Mensaje desencriptado:')
  console.log(JSON.stringify(decrypted, null, 2))
}

const isDirectExecution = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]
if (isDirectExecution) {
  main().catch((error) => {
    console.error('\n❌ Error al desencriptar:', error)
    process.exitCode = 1
  })
}

export { createDidResolver, createSecretsResolver, decryptMessage }