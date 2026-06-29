import axios from 'axios'
import { Wallet } from 'ethers'
import { Message } from 'didcomm-node'
import { writeFile } from 'node:fs/promises'
import config from './config.mjs'

// ---- CONFIGURACION -----------------------------------------------------------

const network = config.encryptDidcommNode.network
const senderCustom = new Wallet(config.encryptDidcommNode.senderWalletPrivateKey)
const subjectDid = config.encryptDidcommNode.subjectDid
const senderPrivKeyMail = config.encryptDidcommNode.senderPrivKeyMail

// ---- MENSAJE A ENCRIPTAR -----------------------------------------------------

const vc = {
    credentialSubject: {
        Name: 'Urko',
        'Last Name': 'Larrañaga Piedra',
        Entity: 'LNET',
        Attendance: 'OK',
        id: 'did:lac:openprotest:0x542758264adf6669940b62b340b0b28b38fbadbb',
    },
    issuer: {
        id: 'did:ethr:lacchain:0x0386801731a4a59f442285dbcce3bc5ec78040fce167e69f62aebef849ffa743bb',
    },
    id: '63ab9444-7e15-4b4e-908a-c70136a0fdcc',
    type: ['VerifiableCredential', 'Workshop AgroWeb32'],
    '@context': ['https://www.w3.org/2018/credentials/v1'],
    issuanceDate: '2026-04-22T18:30:39.000Z',
    expirationDate: '2027-04-22T19:30:39.000Z',
    proof: {
        type: 'JwtProof2020',
        jwt: 'eyJhbGciOiJFUzI1NksiLCJ0eXAiOiJKV1QifQ.eyJleHAiOjE3NjcyOTczOTksInZjIjp7IkBjb250ZXh0IjpbImh0dHBzOi8vd3d3LnczLm9yZy8yMDE4L2NyZWRlbnRpYWxzL3YxIl0sInR5cGUiOlsiVmVyaWZpYWJsZUNyZWRlbnRpYWwiLCJUZXN0IENyZWRlbnRpYWwiXSwiY3JlZGVudGlhbFN1YmplY3QiOnsiTmFtZSI6IlRlc3QiLCJMYXN0IE5hbWUiOiJUZXN0IDEiLCJUeXBlIjoiVXNlciJ9fSwic3ViIjoiZGlkOmV0aHI6Y2VsbzoweDAyOTA1MDgzOWRmZWJmYWMwMDYwMmRmYmQ2YTM1YjEyY2FhMjJlMmE1MDZhMzhhMzI4N2E5MTBhMTc0OGNjZjkxYyIsImp0aSI6IjYzYWI5NDQ0LTdlMTUtNGI0ZS05MDhhLWM3MDEzNmEwZmRjMSIsIm5iZiI6MTczNTc2MTM5OSwiaXNzIjoiZGlkOmV0aHI6Y2VsbzoweDAzYTQxMmU1NmZjZWJjNTE0YjAxYTU4OTVjNzFkZWM2NzQxNzIyYTM3ZWMwMmEwYTBiODc3YTk5YjViZmUwZTE2NCJ9.Rb6NcQyYeXtKjy1m2SM43lKs2Pk5z9_d60UYIssOn303-gSiJeOsZc4-YpXMMpt6TS3iCtwb_9IKa9OKeDExPg',
    },
}

const message = {
    'type': 'https://didcomm.org/basicmessage/2.0/message',
    'body': {
        "type": "ISSUED_VERIFIABLE_CREDENTIAL",
        "credential": vc
    }
}

// ---- HELPERS DE CLAVES -------------------------------------------------------

function toBase64Url(bytes) {
    const bin = Buffer.from(bytes).toString('base64')
    return bin.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function hexToJwk(hex, priv = false) {
    let keyJwk
    if (hex.startsWith('0x')) hex = hex.slice(2)
    if (hex.length % 2 !== 0) {
        throw new Error('Hex string must have even length')
    }
    const bytes = new Uint8Array(hex.length / 2)
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16)
    }
    keyJwk = { kty: 'OKP', crv: 'X25519', x: toBase64Url(bytes) }
    if (priv) { keyJwk = toBase64Url(bytes) }
    return keyJwk
}

function normalizePrivateKey(privateKeyData) {
    const isHexString = /^[0-9a-fA-F]+$/.test(privateKeyData)
    if (privateKeyData.length === 64 && isHexString) {
        return hexToJwk(privateKeyData, true)
    }
    return privateKeyData
}

// ---- RESOLUCION DE DOCUMENTOS DID --------------------------------------------

async function resolve(did) {
    return await axios.get(`${network}/${did}`)
}

const arrayTypePublicKey = ['JsonWebKey2020', 'X25519KeyAgreementKey2019']

async function findVMethodDidCommV2(document, keyAgreement, arrayTypePublicKey, priority = null) {
    let objVM = null
    const res = document.verificationMethod.filter(vm =>
        keyAgreement.includes(vm.id) && arrayTypePublicKey.includes(vm.type))

    if (res.length === 0) {
        return null
    }
    if (priority) {
        objVM = res.find(vm => vm.type === priority)
    }
    if (!objVM) {
        objVM = res.find(vm => vm.type === 'JsonWebKey2020')
    }
    if (!objVM) {
        objVM = res[0]
    }
    return objVM
}

async function findService(document, version = null) {
    let services = document.service
    let selectedService
    let uriService

    if (version) {
        services = services.filter(s => s.type === version)
    } else {
        // si version es null, la prioridad es DIDCommMessaging; si no hay, devuelve otro
        const didCommServices = document.service.filter(s => s.type === 'DIDCommMessaging')
        services = didCommServices.length > 0 ? didCommServices : document.service
    }

    selectedService = services.length > 0 ? services[0] : services

    const endpoint = selectedService.serviceEndpoint
    if (typeof endpoint === 'string') {
        uriService = endpoint
    } else if (typeof endpoint === 'object' && endpoint.uri) {
        uriService = endpoint.uri
    }
    if (selectedService.type === 'DIDCommMessaging') {
        if (typeof selectedService.serviceEndpoint !== 'object' || !selectedService.serviceEndpoint.uri) {
            selectedService = { ...selectedService, serviceEndpoint: { uri: uriService } }
        }
    } else {
        selectedService.type = 'Other'
    }
    return selectedService
}

async function createSimplifiedDidDocument(document, issuer = false) {
    const logContext = '[ createSimplifiedDidDocument ]'
    try {
        let verifMethod
        let service
        const origin = issuer ? 'ISSUER' : 'RECIPIENT'
        const keyAgreement = document.keyAgreement

        if (issuer) {
            verifMethod = await findVMethodDidCommV2(document, keyAgreement, arrayTypePublicKey, 'JsonWebKey2020')
        } else {
            verifMethod = await findVMethodDidCommV2(document, keyAgreement, arrayTypePublicKey, null)
        }

        const typePublicKey = verifMethod.type === 'JsonWebKey2020' ? 'JWK' : 'HEX'

        if (verifMethod && typePublicKey === 'HEX' && verifMethod.publicKeyHex) {
            const publicKeyJwk = hexToJwk(verifMethod.publicKeyHex, false)
            verifMethod.publicKeyJwk = publicKeyJwk
            verifMethod.type = 'JsonWebKey2020'
            delete verifMethod.publicKeyHex
        }

        service = typePublicKey === 'JWK' ? await findService(document, 'DIDCommMessaging') : await findService(document, null)
        if (Array.isArray(service)) { service = service[0] }
        service.id = verifMethod.id

        const simplifiedDocument = {
            id: document.id,
            verificationMethod: [verifMethod],
            authentication: [],
            keyAgreement: [verifMethod.id],
            service: [JSON.parse(JSON.stringify(service))]
        }
        console.log(`${logContext}-Simplified document of ${origin} ready`)
        return simplifiedDocument
    } catch (error) {
        const reason = error.error?.data?.reason || error?.reason || error.error?.reason || error.error || error.info
        console.log(`${logContext}-Failed Code: ${error.code} Reason: ${reason}`)
        throw new Error('[ERR_CREATE_SIMPLIFIED_DIDDOC] Invalid format DidDocument', 1, 500)
    }
}

async function createDidResolver(issuerDID, docSimplIssuer) {
    return {
        resolve: async (did) => {
            if (did === issuerDID) {
                return docSimplIssuer
            }
            const didDocument = await resolve(did).then(result => result.data)
            return await createSimplifiedDidDocument(didDocument, null)
        }
    }
}

async function createSecretsResolver(privateKeyData, issuerDID, docSimplIssuer) {
    const validTypes = ['JsonWebKey2020', 'X25519KeyAgreementKey2019']
    return {
        get_secret: async (kid) => {
            if (kid.split('#')[0] !== issuerDID) return
            const didDocument = JSON.parse(JSON.stringify(docSimplIssuer))
            const objVm = didDocument.verificationMethod.find(vm => vm.id === kid && validTypes.includes(vm.type)) || {}
            const privateKeyJwk = { ...objVm.publicKeyJwk, d: normalizePrivateKey(privateKeyData) }
            return { id: kid, type: objVm.type, privateKeyJwk }
        },
        find_secrets: async (kids) => kids
    }
}

// ---- ENCRIPTACION DIDCOMM V2 -------------------------------------------------

async function encryptDidCommV2(senderPrivKeyMail, issuerDID, message, recipientDID) {
    const logContext = '[ encryptDidCommV2 ]'
    let msg, packFrom

    const docIssuer = await resolve(issuerDID).then(result => result.data)
    const docSimplIssuer = await createSimplifiedDidDocument(docIssuer, true)
    const didResolver = await createDidResolver(issuerDID, docSimplIssuer)
    const secretsResolver = await createSecretsResolver(senderPrivKeyMail, issuerDID, docSimplIssuer)

    try {
        if (typeof message?.type === 'string' && message.type.startsWith('https://didcomm.org/')) {
            message.id = crypto.randomUUID()
            msg = new Message(message)
            packFrom = null
        } else {
            msg = new Message({
                id: crypto.randomUUID(),
                typ: 'application/didcomm-plain+json',
                type: 'https://didcomm.org/basicmessage/2.0/message',
                from: issuerDID,
                to: [recipientDID],
                body: {
                    content: typeof message === 'string' ? message : JSON.stringify(message)
                }
            })
        }

        const [packedMessage] = await msg.pack_encrypted(
            recipientDID,
            packFrom,
            null,
            didResolver,
            secretsResolver,
            { forward: false }
        )
        console.log(`${logContext}-Message encrypted`)
        return JSON.parse(packedMessage)
    } catch (error) {
        const reason = error.error?.data?.reason || error?.reason || error.error?.reason || error.error || error.info
        console.log(`${logContext}-Failed Code: ${error.code} Reason: ${reason}`)
        throw new Error(`ERR_ENCRYPT_DIDCOMMV2: Type error: ${error.code} Description: ${JSON.stringify(reason)}`, 1, 500)
    }
}

// ---- EJECUCION ---------------------------------------------------------------

const issuerDID = `did:lac:opentest:${senderCustom.address}`

console.log("#START ENCRYPTION PROCESS")
encryptDidCommV2(senderPrivKeyMail, issuerDID, message, subjectDid)
    .then(async encrypted => {
        console.log("#ENCRYPTION DONE")
        console.log(JSON.stringify(encrypted, null, 2))
        await writeFile(config.encryptDidcommNode.outputFile, JSON.stringify(encrypted, null, 2))
        console.log("#SAVED ./msg-encrypted-didcomm-node.json")
    })
    .catch(error => {
        console.error("#ENCRYPTION FAILED:", error.message)
        process.exit(1)
    })
