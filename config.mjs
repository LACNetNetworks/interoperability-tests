// config.mjs
// -----------------------------------------------------------------------------
// Configuración centralizada de los scripts encrypt-* y decrypt-*.
//
// Cada propiedad se lee desde una variable de entorno (.env) y, si no está
// definida, usa como valor por defecto la constante que hoy está hardcodeada
// en la parte superior del script correspondiente. Así los scripts siguen
// ejecutándose tal cual aunque no se defina ninguna variable de entorno.
//
// Uso en cada script:
//     import config from './config.mjs'
//     const { issuerDID, receptorDID } = config.encryptVeramo
//
// Las variables de entorno se cargan automáticamente desde ./.env (Node >= 20.12).
// -----------------------------------------------------------------------------

// Carga ./.env si existe. Si no hay archivo .env, se usan los valores por defecto.
try {
  process.loadEnvFile()
} catch {
  /* No hay .env: se usan los defaults definidos abajo. */
}

export default {
  // ===========================================================================
  // encrypt-veramo.mjs   (prefijo de env: EV_)
  // ===========================================================================
  encryptVeramo: {
    issuerDID:
      process.env.EV_ISSUER_DID ||
      'did:lac:openprotest:0x4407b35fceb0dc9db49a24ddb81188ee49b611bd',
    issuerPrivateKey:
      process.env.EV_ISSUER_PRIVATE_KEY ||
      '7541327e4d4f7f205d7617d06da37b28a482b85f62d084ea72b362c4b01fd3d1',
    issuerEncryptionPrivateKey:
      process.env.EV_ISSUER_ENCRYPTION_PRIVATE_KEY ||
      '0x1c118f8fca0048dcc4398734511037c3ba58294b571fe74eba2aa14e4116fdb3',
    receptorDID:
      process.env.EV_RECEPTOR_DID ||
      'did:lac:openprotest:0x3c1a2ccf51db43c83c9c3d2de1b303a285d95298',
    didResolverUrl:
      process.env.EV_DID_RESOLVER_URL || 'https://dev-identity-resolver.l-net.io',
    // Archivo de salida del JWE (hoy hardcodeado en el writeFile del script).
    outputFile: process.env.EV_OUTPUT_FILE || './msg-encrypted-veramo.json',
  },

  // ===========================================================================
  // decrypt-didcomm-node.mjs   (prefijo de env: DDN_)
  // ===========================================================================
  decryptDidcommNode: {
    didResolverUrl:
      process.env.DDN_DID_RESOLVER_URL || 'https://dev-identity-resolver.l-net.io',
    recipientDID:
      process.env.DDN_RECIPIENT_DID ||
      'did:lac:openprotest:0x3c1a2ccf51db43c83c9c3d2de1b303a285d95298',
    recipientEncryptionPrivateKey:
      process.env.DDN_RECIPIENT_ENCRYPTION_PRIVATE_KEY ||
      '0x6c3fdfae051209a6a8e3f154db6c03a01fbb88968ba5a9a6046e16a0e9a769a5',
    packedMessageFile:
      process.env.DDN_PACKED_MESSAGE_FILE || './msg-encrypted-veramo.json',
  },

  // ===========================================================================
  // encrypt-didcomm-node.mjs   (prefijo de env: EDN_)
  // ===========================================================================
  encryptDidcommNode: {
    // Resolver de DIDs (ojo: aquí es http y con barra final, distinto a los demás).
    network: process.env.EDN_NETWORK || 'http://dev-identity-resolver.l-net.io/',
    // Clave privada de la wallet del emisor (new Wallet(...)).
    senderWalletPrivateKey:
      process.env.EDN_SENDER_WALLET_PRIVATE_KEY ||
      '1e956680a20840c7b8dfeda1ce5abfe56eed6295c36c7bcc783e494e6d53b3c9',
    // DID del destinatario al que se cifra.
    subjectDid:
      process.env.EDN_SUBJECT_DID ||
      'did:lac:openprotest:0x3c1a2ccf51db43c83c9c3d2de1b303a285d95298',
    // Clave privada X25519 del emisor (base64url).
    senderPrivKeyMail:
      process.env.EDN_SENDER_PRIV_KEY_MAIL ||
      'Ye1jF149jomS9iL8oE9DJ4unKhDhGflPJ0nPdxIvYfg',
    // Archivo de salida del JWE (hoy hardcodeado en el writeFile del script).
    outputFile: process.env.EDN_OUTPUT_FILE || './msg-encrypted-didcomm-node.json',
  },

  // ===========================================================================
  // decrypt-veramo.mjs   (prefijo de env: DV_)
  // ===========================================================================
  decryptVeramo: {
    privateKeySubject:
      process.env.DV_PRIVATE_KEY_SUBJECT ||
      '0x8b098a612ec36333009998eaedb1092f99232f3c237d5f14d851ca0124f602a8',
    // JWK X25519 del destinatario (cadena JSON con x y d).
    privateMsg:
      process.env.DV_PRIVATE_MSG ||
      '{"kty":"OKP","crv":"X25519","x":"5TEWpDVkMN4EBowXpG2GLvDsCBnC2M6gMT8qsY6YOns","d":"bD_frgUSCaao4_FU22wDoB-7iJaLpammBG4WoOmnaaU"}',
    // Archivo cifrado de entrada (generado por encrypt-didcomm-node.mjs).
    packedMessageFile:
      process.env.DV_PACKED_MESSAGE_FILE || './msg-encrypted-didcomm-node.json',
    recipientDID:
      process.env.DV_RECIPIENT_DID ||
      'did:lac:openprotest:0x3c1a2ccf51db43c83c9c3d2de1b303a285d95298',
    // Fragmento del kid del destinatario (RECIPIENT_KID = recipientDID + fragment).
    recipientKidFragment: process.env.DV_RECIPIENT_KID_FRAGMENT || '#vm-1',
  },
}