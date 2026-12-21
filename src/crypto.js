import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createHmac,
  randomBytes,
  scryptSync,
  timingSafeEqual,
} from 'node:crypto'
import { MeshError } from './errors.js'

export const PROTOCOL_VERSION = 1
const PACKET_PREFIX = Buffer.from('DM1')
const KDF_SALT = Buffer.from('dsh-lan-mesh/v1/key-derivation')

/**
 * Turn a human-shared group passphrase into separate encryption and
 * authentication keys. scrypt makes offline guessing against captured
 * traffic expensive; all nodes use the same fixed salt so they derive
 * the same keys from the same passphrase.
 */
export function deriveKeys(secret) {
  if (typeof secret !== 'string' || secret.length === 0) {
    throw new MeshError('secret_required', 'A non-empty group passphrase is required.')
  }
  const material = scryptSync(secret, KDF_SALT, 64, {
    N: 16384,
    r: 8,
    p: 1,
    maxmem: 64 * 1024 * 1024,
  })
  return {
    encKey: Buffer.from(material.subarray(0, 32)),
    macKey: Buffer.from(material.subarray(32, 64)),
  }
}

export function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex')
}

/** AES-256-GCM JSON sealing with context binding through AAD. */
export function seal(keys, value, aad) {
  const iv = randomBytes(12)
  const cipher = createCipheriv('aes-256-gcm', keys.encKey, iv)
  cipher.setAAD(Buffer.from(aad, 'utf8'))
  const plaintext = Buffer.from(JSON.stringify(value), 'utf8')
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()])
  return Buffer.concat([PACKET_PREFIX, iv, cipher.getAuthTag(), ciphertext])
}

export function open(keys, packet, aad) {
  if (!Buffer.isBuffer(packet) || packet.length < 31 || !packet.subarray(0, 3).equals(PACKET_PREFIX)) {
    throw new MeshError('invalid_payload', 'Encrypted payload has an invalid envelope.')
  }
  const iv = packet.subarray(3, 15)
  const tag = packet.subarray(15, 31)
  const ciphertext = packet.subarray(31)
  try {
    const decipher = createDecipheriv('aes-256-gcm', keys.encKey, iv)
    decipher.setAAD(Buffer.from(aad, 'utf8'))
    decipher.setAuthTag(tag)
    return JSON.parse(Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8'))
  } catch {
    throw new MeshError('invalid_payload', 'Encrypted payload could not be authenticated.')
  }
}

export function requestContext(input) {
  return [
    'DSH-LAN-MESH/1',
    input.method.toUpperCase(),
    input.path,
    input.timestamp,
    input.nonce,
    input.nodeId,
    input.bodyHash,
  ].join('\n')
}

export function requestAad(input) {
  return [
    'DSH-LAN-MESH/1',
    input.method.toUpperCase(),
    input.path,
    input.timestamp,
    input.nonce,
    input.nodeId,
  ].join('|')
}

export function responseAad(requestNonce) {
  return `DSH-LAN-MESH/1|response|${requestNonce}`
}

export function signRequest(keys, input) {
  return createHmac('sha256', keys.macKey).update(requestContext(input)).digest('base64url')
}

export function verifyRequest(keys, input, signature) {
  if (typeof signature !== 'string') return false
  const expected = Buffer.from(signRequest(keys, input), 'utf8')
  const actual = Buffer.from(signature, 'utf8')
  return expected.length === actual.length && timingSafeEqual(expected, actual)
}

export function beaconContext(beacon) {
  return [
    'DSH-LAN-MESH-BEACON/1',
    beacon.nodeId,
    beacon.name,
    beacon.platform,
    beacon.port,
    beacon.timestamp,
    beacon.nonce,
  ].join('\n')
}

export function signBeacon(keys, beacon) {
  return createHmac('sha256', keys.macKey).update(beaconContext(beacon)).digest('base64url')
}

export function verifyBeacon(keys, beacon) {
  if (!beacon || typeof beacon.signature !== 'string') return false
  const expected = Buffer.from(signBeacon(keys, beacon), 'utf8')
  const actual = Buffer.from(beacon.signature, 'utf8')
  return expected.length === actual.length && timingSafeEqual(expected, actual)
}
