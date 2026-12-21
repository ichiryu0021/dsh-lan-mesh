import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { MeshService } from '../src/meshService.js'
import { FakeHarness } from './fakeHarness.mjs'

async function start(root, name, platform) {
  const harness = new FakeHarness(root)
  await harness.workspaceRegistry.create(path.join(root, `${name}-workspace`), `${name} workspace`)
  await harness.sessionController.create({ cwd: path.join(root, `${name}-workspace`) })
  const service = new MeshService({
    ctx: harness,
    platform,
    config: {
      name,
      dataDir: path.join(root, `${name}-data`),
      workspaceRoot: path.join(root, `workspaces-${name}`),
      discovery: false,
      host: '127.0.0.1',
      port: 0,
      rpcTimeoutMs: 4000,
      pushTimeoutMs: 10000,
    },
  })
  await service.init()
  return { harness, service }
}

test('approval pairing establishes per-device keys without a shared passphrase, allows RPC, and revocation blocks the peer', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-pairing-'))
  const a = await start(root, 'Pair Windows', 'win32')
  const b = await start(root, 'Pair Mac', 'darwin')
  try {
    assert.equal(a.service.keys, null)
    assert.equal(b.service.keys, null)
    assert.equal(a.service.status().network.running, true)
    assert.equal(a.service.pairing.ready, true)
    assert.equal(b.service.pairing.ready, true)

    const requested = await a.service.requestPairing(`http://127.0.0.1:${b.service.port}`)
    assert.equal(requested.status, 'pending')
    assert.match(requested.sasCode, /^\d{6}$/)
    const snapshotB = await b.service.pairingState()
    assert.equal(snapshotB.incoming.length, 1)
    assert.equal(snapshotB.incoming[0].requestId, requested.requestId)
    assert.equal(snapshotB.incoming[0].sasCode, requested.sasCode)
    assert.equal(snapshotB.incoming[0].from.name, 'Pair Windows')

    // Before approval no main RPC is possible: the server has no key for this caller.
    const before = await a.service.refreshPeers()
    assert.equal(before.nodes.some((peer) => peer.online), false)

    const approved = await b.service.approvePairing(requested.requestId)
    assert.equal(approved.status, 'paired')
    assert.equal(approved.nodeId, a.service.nodeId)
    // The initiator's background poll (or an explicit snapshot) completes its side.
    await new Promise((resolve) => setTimeout(resolve, 100))
    const snapshotA = await a.service.pairingState()
    assert.equal(snapshotA.paired.length, 1)
    assert.equal(snapshotA.paired[0].nodeId, b.service.nodeId)
    assert.equal(snapshotA.outgoing.length, 0)
    assert.equal(snapshotA.legacy.secretConfigured, false)
    assert.equal(b.service.status().pairing.pairedCount, 1)
    assert.ok(a.service.pairing.keysFor(b.service.nodeId))
    assert.ok(b.service.pairing.keysFor(a.service.nodeId))

    // Paired devices now speak normal encrypted Mesh RPC without any legacy passphrase.
    const refreshed = await a.service.refreshPeers()
    const peerB = refreshed.nodes.find((peer) => peer.nodeId === b.service.nodeId)
    assert.equal(peerB.online, true)
    assert.equal(peerB.name, 'Pair Mac')
    const sessions = await a.service.listSessions('Pair Mac')
    assert.equal(sessions.nodes[0].nodeName, 'Pair Mac')
    assert.equal(sessions.nodes[0].sessions.length, 1)

    // Revoking on the responder immediately removes the key used to accept the initiator.
    const revoked = await b.service.revokePairing(a.service.nodeId)
    assert.equal(revoked.revoked, true)
    assert.equal(await b.service.pairing.keysFor(a.service.nodeId), null)
    const afterRevoke = await a.service.refreshPeers()
    const offline = afterRevoke.nodes.find((peer) => peer.nodeId === b.service.nodeId)
    assert.equal(offline.online, false)
    assert.equal(offline.lastError.code, 'unauthorized')
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('pairing request can be rejected and never yields keys', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-pairing-reject-'))
  const a = await start(root, 'Requester', 'win32')
  const b = await start(root, 'Responder', 'darwin')
  try {
    const requested = await a.service.requestPairing(`http://127.0.0.1:${b.service.port}`)
    const rejected = await b.service.rejectPairing(requested.requestId)
    assert.equal(rejected.status, 'rejected')
    await new Promise((resolve) => setTimeout(resolve, 100))
    const state = await a.service.pairingState()
    assert.equal(state.paired.length, 0)
    assert.equal(a.service.pairing.keysFor(b.service.nodeId), null)
    assert.equal((await a.service.refreshPeers()).nodes.filter((peer) => peer.online).length, 0)
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})
