import test from 'node:test'
import assert from 'node:assert/strict'
import dgram from 'node:dgram'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { deriveKeys } from '../src/crypto.js'
import { makeBeacon } from '../src/transport.js'
import { MeshService } from '../src/meshService.js'
import { FakeHarness } from './fakeHarness.mjs'

async function freeUdpPort() {
  const socket = dgram.createSocket('udp4')
  await new Promise((resolve, reject) => {
    socket.once('error', reject)
    socket.bind(0, '127.0.0.1', resolve)
  })
  const port = socket.address().port
  await new Promise((resolve) => socket.close(resolve))
  return port
}

async function waitFor(predicate, timeoutMs = 2500) {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    if (await predicate()) return true
    await new Promise((resolve) => setTimeout(resolve, 25))
  }
  return false
}

test('UDP discovery accepts only correctly signed beacons and adds the peer', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-mesh-discovery-'))
  const announcePort = await freeUdpPort()
  const dataDir = path.join(root, 'node-data')
  const harness = new FakeHarness(root)
  const service = new MeshService({
    ctx: harness,
    platform: 'win32',
    config: {
      name: 'Discovery Receiver',
      dataDir,
      workspaceRoot: path.join(root, 'workspaces'),
      discovery: true,
      pairing: false,
      discoveryTargets: ['127.0.0.1'],
      announcePort,
      announceMs: 60_000,
      host: '127.0.0.1',
      port: 0,
    },
  })
  const sender = dgram.createSocket('udp4')
  try {
    await service.init()
    const status = await service.setSecret('discovery shared passphrase')
    assert.equal(status.discovery.running, true)
    assert.equal(status.discovery.enabled, true)
    const keys = deriveKeys('discovery shared passphrase')
    const wrong = deriveKeys('wrong discovery passphrase')
    const beaconNode = { nodeId: 'beacon-node-123456', name: 'Nearby Mac', platform: 'darwin', port: 54545 }
    const wrongBeacon = makeBeacon(wrong, beaconNode)
    await new Promise((resolve, reject) => sender.send(Buffer.from(JSON.stringify(wrongBeacon)), announcePort, '127.0.0.1', (error) => error ? reject(error) : resolve()))
    await new Promise((resolve) => setTimeout(resolve, 150))
    assert.equal(service.status().peers.length, 0)
    const rightBeacon = makeBeacon(keys, beaconNode)
    await new Promise((resolve, reject) => sender.send(Buffer.from(JSON.stringify(rightBeacon)), announcePort, '127.0.0.1', (error) => error ? reject(error) : resolve()))
    const appeared = await waitFor(() => service.status().peers.length === 1)
    assert.equal(appeared, true)
    const peer = service.status().peers[0]
    assert.equal(peer.nodeId, beaconNode.nodeId)
    assert.equal(peer.name, 'Nearby Mac')
    assert.equal(peer.platform, 'darwin')
    assert.equal(peer.url, `http://127.0.0.1:${beaconNode.port}`)
    assert.equal(peer.source, 'discovery')

    // Removing a discovered peer also blocks its next beacons; otherwise UDP
    // discovery would silently re-add it within one announce interval.
    const removed = await service.removePeer('Nearby Mac')
    assert.equal(removed.removed, 1)
    const freshBeacon = makeBeacon(keys, beaconNode)
    await new Promise((resolve, reject) => sender.send(Buffer.from(JSON.stringify(freshBeacon)), announcePort, '127.0.0.1', (error) => error ? reject(error) : resolve()))
    await new Promise((resolve) => setTimeout(resolve, 150))
    assert.equal(service.status().peers.length, 0)
  } finally {
    try { sender.close() } catch {}
    await service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})
