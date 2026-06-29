// encrypt-veramo.mjs
// -----------------------------------------------------------------------------
// Versión LOCAL de la encriptación DIDComm con Veramo, pero con DATOS REALES.
//
// A diferencia de `nuevo-test-pack.mjs` (que usa un servidor Veramo remoto vía
// AgentRestClient apuntando a http://localhost:3330/agent), aquí el agente corre
// 100% en memoria dentro de este proceso:
//   - KeyManager + kms-local  -> manejo de claves en memoria
//   - DIDResolverPlugin       -> resuelve los DIDs reales contra el resolver HTTP
//                                de LACChain (https://dev-identity-resolver.l-net.io)
//   - DIDComm                 -> empaqueta (cifra) el mensaje
//
// No necesita el servidor Veramo remoto; solo consulta el resolver de DIDs.
// -----------------------------------------------------------------------------

import { createAgent } from '@veramo/core'
import { KeyManager, MemoryKeyStore, MemoryPrivateKeyStore } from '@veramo/key-manager'
import { KeyManagementSystem } from '@veramo/kms-local'
import { DIDResolverPlugin } from '@veramo/did-resolver'
import { DIDComm } from '@veramo/did-comm'
import { Resolver } from 'did-resolver'
import { createHash } from 'node:crypto'
import { writeFile } from 'node:fs/promises'
import config from './config.mjs'

// =============================================================================
// VALORES HARDCODEADOS (datos reales tomados de nuevo-test-pack.mjs)
// =============================================================================
const strip0x = (value) => value?.replace(/^0x/i, '')

const issuerDID = config.encryptVeramo.issuerDID
const issuerPrivateKey = strip0x(config.encryptVeramo.issuerPrivateKey)
const issuerEncryptionPrivateKey = strip0x(config.encryptVeramo.issuerEncryptionPrivateKey)
const receptorDID = config.encryptVeramo.receptorDID
const issuerEncryptionKid = `${issuerDID}#vm-1`
const receptorAgreementDidUrl = `${receptorDID}#vm-1`
const issuerAgreementDidUrl = `${issuerDID}#vm-1`

// Resolver de DIDs (LACChain). Igual que en decrypt-didcomm-node.mjs.
const DID_RESOLVER_URL = config.encryptVeramo.didResolverUrl
const DEFAULT_DID_RESOLVER_URL = DID_RESOLVER_URL || null

function getResolverUrl(resolverUrl = DEFAULT_DID_RESOLVER_URL) {
  return resolverUrl ?? DEFAULT_DID_RESOLVER_URL
}
// =============================================================================

// --- Resolver DID HTTP contra el resolver de LACChain ------------------------
// Trae el DID Document real desde `${DID_RESOLVER_URL}/${did}` y lo deja apto
// para DIDComm v2 (rellena keyAgreement/authentication si hiciera falta).
async function fetchDidDocument(did, resolverUrl = DEFAULT_DID_RESOLVER_URL) {
  const base = getResolverUrl(resolverUrl).replace(/\/+$/, '')
  const response = await fetch(`${base}/${did}`)
  if (!response.ok) {
    const body = await response.text()
    throw new Error(`HTTP ${response.status} resolviendo ${did}: ${body}`)
  }
  const doc = await response.json()

  // Blindaje mínimo para DIDComm v2 (igual criterio que decrypt-didcomm-node.mjs)
  if (doc && typeof doc === 'object') {
    if (!Array.isArray(doc.service)) doc.service = []
    if (Array.isArray(doc.verificationMethod)) {
      const firstVmId = doc.verificationMethod[0]?.id || `${did}#vm-1`
      if (!Array.isArray(doc.keyAgreement) || doc.keyAgreement.length === 0) {
        doc.keyAgreement = [firstVmId]
      }
      if (!Array.isArray(doc.authentication) || doc.authentication.length === 0) {
        doc.authentication = [firstVmId]
      }
    }
  }
  return doc
}

// Resolver para el método "lac" (firma estándar de did-resolver).
const lacResolver = {
  lac: async (did) => {
    try {
      const didDocument = await fetchDidDocument(did)
      return { didResolutionMetadata: {}, didDocument, didDocumentMetadata: {} }
    } catch (error) {
      return {
        didResolutionMetadata: { error: 'notFound', message: error.message },
        didDocument: null,
        didDocumentMetadata: {},
      }
    }
  },
}

// --- Agente Veramo local (resuelve DIDs reales por HTTP) ----------------------
const agent = createAgent({
  plugins: [
    new KeyManager({
      store: new MemoryKeyStore(),
      kms: {
        local: new KeyManagementSystem(new MemoryPrivateKeyStore()),
      },
    }),
    new DIDResolverPlugin({
      resolver: new Resolver(lacResolver),
    }),
    new DIDComm(),
  ],
})

// --- Setup de claves del emisor en el KeyManager -----------------------------
// Para anoncrypt no es estrictamente necesario (se genera una clave efímera),
// pero importamos las claves reales del emisor para dejar el agente completo
// y listo también para authcrypt.
await agent.keyManagerImport({
  kid: `${issuerDID}#controller`,
  type: 'Secp256k1',
  privateKeyHex: issuerPrivateKey,
  kms: 'local',
})
await agent.keyManagerImport({
  kid: issuerEncryptionKid,
  type: 'X25519',
  privateKeyHex: issuerEncryptionPrivateKey,
  kms: 'local',
})

// --- APV (sha256 del DID URL de acuerdo del receptor) ------------------------
const apvBuffer = createHash('sha256').update(receptorAgreementDidUrl).digest()
const apvPlainValue = Buffer.from(apvBuffer).toString('base64url').replace(/=/g, '')

// --- Mensaje a cifrar --------------------------------------------------------
const message = {
  type: 'https://didcomm.org/basicmessage/2.0/message',
  from: issuerDID,
  to: [receptorDID],
  id: 'test-message',
  body: { content: 'Hola mundo lnet' },
}

// Resolvemos el DID del receptor con el resolver real.
const resolved = await agent.resolveDid({ didUrl: receptorDID })
const receptorDidDoc = resolved.didDocument

console.log('Empaquetando (anoncrypt) con APV:', apvPlainValue)
console.log('DID receptor:', receptorDID)
console.log('VM destino:', receptorAgreementDidUrl)
console.log('DID Document receptor:', JSON.stringify(receptorDidDoc, null, 2))

// --- Empaquetado / cifrado (anoncrypt, misma estrategia que el archivo base) --
const packedMessage = await agent.packDIDCommMessage({
  packing: 'anoncrypt',
  message,
  options: {
    recipientKids: [receptorAgreementDidUrl],
    alg: 'ECDH-ES+A256KW',
    enc: 'A256GCM',
    apv: apvPlainValue,
    didDoc: receptorDidDoc,
  },
})

const jwe =
  typeof packedMessage.message === 'string'
    ? JSON.parse(packedMessage.message)
    : packedMessage.message

const header = JSON.parse(Buffer.from(jwe.protected, 'base64url').toString('utf8'))

await writeFile(config.encryptVeramo.outputFile, JSON.stringify(jwe, null, 2))

console.log('\n✅ JWE generado y guardado en ./msg-encrypted-veramo.json')
console.log('Protected header:', JSON.stringify(header, null, 2))