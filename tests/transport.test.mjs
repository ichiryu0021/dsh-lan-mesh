import test from 'node:test'
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { deriveKeys, open, requestAad, responseAad, seal, sha256Hex, signRequest } from '../src/crypto.js'
import { MeshError } from '../src/errors.js'
import { MeshServer, RPC_PATH, rpcCall } from '../src/transport.js'

async function startServer(handle, overrides = {}) {
  const keys = deriveKeys('transport test shared passphrase')
  const server = new MeshServer({
    host: '127.0.0.1',
    port: 0,
    keys,
    nodeId: 'server-node-123',
    handle,
    ...overrides,
  })
  const port = await server.start()
  return { server, keys, port, url: `http://127.0.0.1:${port}` }
}

async function sealedRequest(keys, url, { action = 'echo', params = {}, nonce, timestamp, nodeId = 'client-node-456' } = {}) {
  const ts = timestamp ?? String(Date.now())
  const n = nonce ?? randomBytes(18).toString('base64url')
  const packet = seal(keys, { action, params }, requestAad({ method: 'POST', path: RPC_PATH, timestamp: ts, nonce: n, nodeId }))
  const bodyHash = sha256Hex(packet)
  const signature = signRequest(keys, { method: 'POST', path: RPC_PATH, timestamp: ts, nonce: n, nodeId, bodyHash })
  return {
    packet,
    nonce: n,
    fetch: () => fetch(`${url}${RPC_PATH}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/octet-stream',
        'x-dsh-mesh-node': nodeId,
        'x-dsh-mesh-timestamp': ts,
        'x-dsh-mesh-nonce': n,
        'x-dsh-mesh-signature': signature,
      },
      body: packet,
    }),
  }
}

test('RPC server rejects replays, tampered bodies, stale envelopes, and wrong keys', async () => {
  let calls = 0
  const { server, keys, url } = await startServer(async (action, params) => {
    calls += 1
    return { action, value: params.value, calls }
  })
  try {
    const request = await sealedRequest(keys, url, { params: { value: 7 } })
    const response = await request.fetch()
    assert.equal(response.status, 200)
    const opened = open(keys, Buffer.from(await response.arrayBuffer()), responseAad(request.nonce))
    assert.equal(opened.ok, true)
    assert.deepEqual(opened.result, { action: 'echo', value: 7, calls: 1 })

    // Exact replay of the same authenticated nonce fails and never reaches the handler.
    const replay = await request.fetch()
    assert.equal(replay.status, 401)
    assert.equal(calls, 1)

    const tamperedSource = await sealedRequest(keys, url)
    const tamperedPacket = Buffer.from(tamperedSource.packet)
    tamperedPacket[tamperedPacket.length - 2] ^= 1
    const tamperedResponse = await fetch(`${url}${RPC_PATH}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/octet-stream',
        'x-dsh-mesh-node': 'client-node-456',
        'x-dsh-mesh-timestamp': String(Date.now()),
        'x-dsh-mesh-nonce': randomBytes(18).toString('base64url'),
        'x-dsh-mesh-signature': 'not-a-valid-signature',
      },
      body: tamperedPacket,
    })
    assert.equal(tamperedResponse.status, 401)
    assert.equal(calls, 1)

    const stale = await sealedRequest(keys, url, { timestamp: String(Date.now() - 180_000) })
    assert.equal((await stale.fetch()).status, 401)
    assert.equal(calls, 1)

    const wrongKeys = deriveKeys('a completely different passphrase')
    const wrong = await sealedRequest(wrongKeys, url)
    assert.equal((await wrong.fetch()).status, 401)
    assert.equal(calls, 1)
  } finally {
    await server.stop()
  }
})

test('authenticated handler errors are encrypted with stable codes and details', async () => {
  const { server, keys, url } = await startServer(async (action) => {
    if (action === 'fail') throw new MeshError('test_failure', 'intentional failure', { field: 'x' })
    return { fine: true }
  })
  try {
    const ok = await rpcCall({ keys, selfNodeId: 'client-node-456', url, action: 'ok' })
    assert.deepEqual(ok, { fine: true })
    await assert.rejects(
      () => rpcCall({ keys, selfNodeId: 'client-node-456', url, action: 'fail' }),
      (error) => error instanceof MeshError && error.code === 'test_failure' && error.details.field === 'x' && /intentional failure/.test(error.message),
    )
    await assert.rejects(
      () => rpcCall({ keys: deriveKeys('wrong key passphrase'), selfNodeId: 'client-node-456', url, action: 'ok' }),
      (error) => error.code === 'unauthorized',
    )
  } finally {
    await server.stop()
  }
})

test('oversized and malformed HTTP requests are refused before dispatch', async () => {
  let calls = 0
  const { server, keys, url } = await startServer(async () => {
    calls += 1
    return { ok: true }
  }, { maxBodyBytes: 512 })
  try {
    const request = await sealedRequest(keys, url, { params: { text: 'x'.repeat(1000) } })
    // The sealed body exceeds the server's raw-body limit even though it is validly signed.
    const response = await fetch(`${url}${RPC_PATH}`, {
      method: 'POST',
      headers: {
        'content-type': 'application/octet-stream',
        'x-dsh-mesh-node': 'client-node-456',
        'x-dsh-mesh-timestamp': String(Date.now()),
        'x-dsh-mesh-nonce': randomBytes(18).toString('base64url'),
        'x-dsh-mesh-signature': 'unused-because-body-is-too-large',
      },
      body: request.packet,
    })
    assert.equal(response.status, 413)
    assert.equal((await fetch(`${url}/not-a-route`, { method: 'POST', body: 'x' })).status, 404)
    assert.equal((await fetch(`${url}${RPC_PATH}`, { method: 'GET' })).status, 404)
    assert.equal(calls, 0)
  } finally {
    await server.stop()
  }
})
