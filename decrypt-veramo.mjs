// Desencriptado de un mensaje DIDComm v2 (anoncrypt) USANDO EL MODULO DE VERAMO.
//
// El mensaje fue empaquetado por didcomm-node con:
//     alg = "ECDH-ES+A256KW"  (acuerdo X25519 + AES Key Wrap)
//     enc = "XC20P"           (XChaCha20-Poly1305)
//
// @veramo/did-comm v7 soporta exactamente esa combinacion: en unpackDIDCommMessage
// selecciona internamente `xc20pAnonDecrypterX25519WithA256KW`. Para que el agente
// pueda localizar la clave del destinatario hace falta:
//   1. KeyManager + kms-local con la clave privada X25519 importada.
//   2. DIDManager con el DID del destinatario importado (apuntando a esa clave).
//   3. Un IResolver que resuelva el DID y exponga el keyAgreement (#vm-2).
//      Como no hay driver on-chain para `did:lac`, registramos un resolver propio
//      que devuelve el documento DID con la clave publica del destinatario.

import { createAgent } from '@veramo/core';
import { KeyManager, MemoryKeyStore, MemoryPrivateKeyStore } from '@veramo/key-manager';
import { KeyManagementSystem } from '@veramo/kms-local';
import { DIDManager, MemoryDIDStore, AbstractIdentifierProvider } from '@veramo/did-manager';
import { DIDResolverPlugin } from '@veramo/did-resolver';
import { DIDComm } from '@veramo/did-comm';
import { Resolver } from 'did-resolver';
import { readFile } from 'node:fs/promises';
import config from './config.mjs';

// ---- DATOS DE ENTRADA --------------------------------------------------------

const privateKeySubject = config.decryptVeramo.privateKeySubject;
const privateMsg = config.decryptVeramo.privateMsg;
// El mensaje cifrado se lee desde el archivo generado por encryp-didcomm-node.mjs.
const msg = await readFile(new URL(config.decryptVeramo.packedMessageFile, import.meta.url), 'utf8');

// ---- Clave del destinatario a partir del JWK (propiedad "d") ------------------

const b64uToHex = (s) => Buffer.from(s, 'base64url').toString('hex');

const jwk = JSON.parse(privateMsg);
const privateKeyHex = b64uToHex(jwk.d); // clave privada X25519
const publicKeyHex = b64uToHex(jwk.x);  // clave publica X25519

const RECIPIENT_DID = config.decryptVeramo.recipientDID;
const RECIPIENT_KID = `${RECIPIENT_DID}${config.decryptVeramo.recipientKidFragment}`; // coincide con recipients[].header.kid

// ---- Resolver propio para did:lac --------------------------------------------
// Devuelve un documento DID con el keyAgreement #vm-2 = clave publica X25519.
// (En produccion esto lo daria el resolver on-chain de LACChain.)

const verificationMethod = {
  id: RECIPIENT_KID,
  type: 'X25519KeyAgreementKey2019',
  controller: RECIPIENT_DID,
  publicKeyHex,
};

const lacResolver = {
  lac: async (did) => ({
    didResolutionMetadata: { contentType: 'application/did+ld+json' },
    didDocumentMetadata: {},
    didDocument: {
      '@context': ['https://www.w3.org/ns/did/v1'],
      id: RECIPIENT_DID,
      verificationMethod: [verificationMethod],
      // El VM se embebe completo (no como string) para no depender de la
      // dereferenciacion por fragmento.
      keyAgreement: [verificationMethod],
    },
  }),
};

// Provider minimo: el desempaquetado solo usa didManagerGet/Import, no crea DIDs.
class LacIdentifierProvider extends AbstractIdentifierProvider {
  defaultKms = 'local';
  async createIdentifier() { throw new Error('not_implemented'); }
  async deleteIdentifier() { return true; }
  async addKey() { throw new Error('not_implemented'); }
  async removeKey() { throw new Error('not_implemented'); }
  async addService() { throw new Error('not_implemented'); }
  async removeService() { throw new Error('not_implemented'); }
}

// ---- Agente Veramo -----------------------------------------------------------

const agent = createAgent({
  plugins: [
    new KeyManager({
      store: new MemoryKeyStore(),
      kms: { local: new KeyManagementSystem(new MemoryPrivateKeyStore()) },
    }),
    new DIDManager({
      store: new MemoryDIDStore(),
      defaultProvider: 'did:lac',
      providers: { 'did:lac': new LacIdentifierProvider() },
    }),
    new DIDResolverPlugin({ resolver: new Resolver(lacResolver) }),
    new DIDComm(),
  ],
});

async function main() {
  // 1. Importar el DID del destinatario con su clave X25519 (privada en el KMS).
  await agent.didManagerImport({
    did: RECIPIENT_DID,
    provider: 'did:lac',
    controllerKeyId: publicKeyHex,
    keys: [
      {
        kid: publicKeyHex,
        type: 'X25519',
        kms: 'local',
        publicKeyHex,
        privateKeyHex,
      },
    ],
    services: [],
  });

  // 2. Desempaquetar (desencriptar) con el modulo de Veramo.
  const { message, metaData } = await agent.unpackDIDCommMessage({ message: msg });

  console.log('packing:', metaData.packing);
  console.log('\n===== MENSAJE DESENCRIPTADO (Veramo) =====\n');
  console.log(JSON.stringify(message, null, 2));
}

main().catch((e) => {
  console.error('Error al desempaquetar con Veramo:', e);
  process.exit(1);
});
