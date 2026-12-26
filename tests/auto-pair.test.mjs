import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { MeshService } from '../src/meshService.js'
import { isPrivateAddress } from '../src/pairing.js'
import { accountAnchorFor, anchorLabel, anchorsMatch } from '../src/accountAnchor.js'
import { FakeHarness } from './fakeHarness.mjs'

const ACCOUNT = 'acc-9f2c41e0-7788'
const OTHER_ACCOUNT = 'acc-0000dead-beef'

async function start(root, name, platform, { userId, autoPair } = {}) {
  const harness = new FakeHarness(root)
  if (userId) harness.signInAs(userId)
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
      ...(autoPair === undefined ? {} : { autoPair }),
      rpcTimeoutMs: 4000,
      pushTimeoutMs: 10000,
    },
  })
  await service.init()
  return { harness, service }
}

test('the account anchor is stable, comparable, and never carries the account id', () => {
  const a = accountAnchorFor(ACCOUNT)
  const b = accountAnchorFor(ACCOUNT)
  const c = accountAnchorFor(OTHER_ACCOUNT)
  assert.equal(typeof a, 'string')
  assert.equal(a, b)
  assert.equal(anchorsMatch(a, b), true)
  assert.equal(anchorsMatch(a, c), false)
  assert.equal(anchorsMatch(a, null), false)
  assert.equal(a.includes(ACCOUNT), false)
  assert.equal(JSON.stringify({ a }).includes(ACCOUNT), false)
  assert.equal(accountAnchorFor(''), null)
  assert.equal(accountAnchorFor(null), null)
  assert.match(anchorLabel(a), /^[A-Z0-9]{6,8}$/)
})

test('auto pairing only trusts addresses that cannot be reached from the internet', () => {
  assert.equal(isPrivateAddress('127.0.0.1'), true)
  assert.equal(isPrivateAddress('192.168.31.20'), true)
  assert.equal(isPrivateAddress('10.1.2.3'), true)
  assert.equal(isPrivateAddress('172.16.9.9'), true)
  assert.equal(isPrivateAddress('172.5.5.5'), false)
  assert.equal(isPrivateAddress('169.254.1.1'), true)
  assert.equal(isPrivateAddress('::1'), true)
  assert.equal(isPrivateAddress('fe80::1234'), true)
  assert.equal(isPrivateAddress('[fd00::1]'), true)
  assert.equal(isPrivateAddress('8.8.8.8'), false)
  assert.equal(isPrivateAddress(''), false)
  assert.equal(isPrivateAddress(undefined), false)
})

test('two nodes signed into the same DeepSeek account pair without a human click', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auto-pair-'))
  const a = await start(root, 'Auto Windows', 'win32', { userId: ACCOUNT })
  const b = await start(root, 'Auto Mac', 'darwin', { userId: ACCOUNT })
  try {
    assert.equal(a.service.pairing.autoPairActive, true)
    assert.equal(b.service.pairing.autoPairActive, true)
    assert.equal(a.service.status().pairing.autoPair, 'account')
    assert.equal(a.service.status().pairing.accountStatus, 'ready')
    assert.equal(a.service.status().pairing.accountLabel, b.service.status().pairing.accountLabel)

    const requested = await a.service.requestPairing(`http://127.0.0.1:${b.service.port}`)
    assert.equal(requested.status, 'paired')
    assert.equal(requested.pairedBy, 'account')
    assert.equal(requested.nodeId, b.service.nodeId)

    const stateB = await b.service.pairingState()
    assert.equal(stateB.incoming.length, 0, 'no approval prompt should linger')
    assert.equal(stateB.paired.length, 1)
    assert.equal(stateB.paired[0].nodeId, a.service.nodeId)
    assert.equal(stateB.paired[0].pairedBy, 'account')

    const stateA = await a.service.pairingState()
    assert.equal(stateA.outgoing.length, 0)
    assert.equal(stateA.paired.length, 1)
    assert.equal(stateA.paired[0].pairedBy, 'account')
    assert.ok(a.service.pairing.keysFor(b.service.nodeId))
    assert.ok(b.service.pairing.keysFor(a.service.nodeId))

    // The derived keys agree on both sides, so the mesh RPC works immediately.
    const refreshed = await a.service.refreshPeers()
    const peerB = refreshed.nodes.find((node) => node.nodeId === b.service.nodeId)
    assert.equal(peerB.online, true)
    const fromB = await b.service.refreshPeers()
    assert.equal(fromB.nodes.find((node) => node.nodeId === a.service.nodeId).online, true)
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('a different DeepSeek account still requires the confirmation code and a click', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auto-other-'))
  const a = await start(root, 'Account One', 'win32', { userId: ACCOUNT })
  const b = await start(root, 'Account Two', 'darwin', { userId: OTHER_ACCOUNT })
  try {
    const requested = await a.service.requestPairing(`http://127.0.0.1:${b.service.port}`)
    assert.equal(requested.status, 'pending')
    assert.match(requested.sasCode, /^\d{6}$/)
    assert.equal(a.service.pairing.keysFor(b.service.nodeId), null)

    const stateB = await b.service.pairingState()
    assert.equal(stateB.paired.length, 0)
    assert.equal(stateB.incoming.length, 1)
    assert.equal(stateB.incoming[0].sameAccount, false, 'the anchor tags must not match')

    const approved = await b.service.approvePairing(requested.requestId)
    assert.equal(approved.status, 'paired')
    const pairedB = await b.service.pairingState()
    assert.equal(pairedB.paired[0].pairedBy, 'approval')
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('a signed-out node stays manual, and autoPair "off" disables the shortcut', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auto-off-'))
  const a = await start(root, 'No Account', 'win32')
  const b = await start(root, 'With Account', 'darwin', { userId: ACCOUNT })
  const c = await start(root, 'Same Account Off', 'linux', { userId: ACCOUNT, autoPair: 'off' })
  try {
    assert.equal(a.service.pairing.autoPairActive, false)
    assert.equal(a.service.status().pairing.accountStatus, 'unavailable')

    const first = await a.service.requestPairing(`http://127.0.0.1:${b.service.port}`)
    assert.equal(first.status, 'pending')
    await b.service.rejectPairing(first.requestId)

    const second = await b.service.requestPairing(`http://127.0.0.1:${c.service.port}`)
    assert.equal(second.status, 'pending', 'autoPair off must fall back to approval')
    assert.equal(c.service.status().pairing.autoPair, 'off')
    assert.equal(await c.service.pairing.keysFor(b.service.nodeId), null)
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    await c.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('a discovered same-account node is paired by the background sweep alone', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auto-sweep-'))
  const a = await start(root, 'Sweep A', 'win32', { userId: ACCOUNT })
  const b = await start(root, 'Sweep B', 'darwin', { userId: ACCOUNT })
  try {
    // The lower node id owns the initiation, so exactly one side sweeps.
    const lower = a.service.nodeId < b.service.nodeId ? a : b
    const upper = lower === a ? b : a
    const announce = upper.service.pairing.makeAnnounce()
    assert.ok(announce.anchorTag, 'announcements must carry the anchor tag')
    const peer = lower.service.pairing.acceptAnnounce(announce, '127.0.0.1', `http://127.0.0.1:${upper.service.port}`)
    assert.equal(peer.nodeId, upper.service.nodeId)
    assert.equal(lower.service.pairing.matchesAnchor(peer), true)

    await lower.service.pairing.autoSweepNow()

    const stateLower = await lower.service.pairingState()
    const stateUpper = await upper.service.pairingState()
    assert.equal(stateLower.paired.length, 1)
    assert.equal(stateLower.paired[0].pairedBy, 'account')
    assert.equal(stateUpper.paired.length, 1, 'the responder paired without a click too')
    assert.equal(stateUpper.incoming.length, 0)
    assert.ok(lower.service.pairing.keysFor(upper.service.nodeId))
    assert.ok(upper.service.pairing.keysFor(lower.service.nodeId))
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('unpairing a same-account device stops it from silently pairing back', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auto-revoke-'))
  const a = await start(root, 'Revoke A', 'win32', { userId: ACCOUNT })
  const b = await start(root, 'Revoke B', 'darwin', { userId: ACCOUNT })
  try {
    // The sweep only runs on the lower node id, so drive the suppression there.
    const lower = a.service.nodeId < b.service.nodeId ? a : b
    const upper = lower === a ? b : a

    const requested = await a.service.requestPairing(`http://127.0.0.1:${b.service.port}`)
    assert.equal(requested.status, 'paired')

    // Both sides forget the pairing, as unpairing in the panel does locally.
    const revoked = await lower.service.revokePairing(upper.service.nodeId)
    assert.equal(revoked.revoked, true)
    await upper.service.revokePairing(lower.service.nodeId)
    const afterRevoke = await lower.service.pairingState()
    assert.equal(afterRevoke.autoPair.suppressed.includes(upper.service.nodeId), true)
    assert.equal(lower.service.pairing.keysFor(upper.service.nodeId), null)

    const again = await upper.service.requestPairing(`http://127.0.0.1:${lower.service.port}`)
    assert.equal(again.status, 'pending', 'a revoked device must be approved by hand again')
    assert.equal((await lower.service.pairingState()).incoming[0].sameAccount, true, 'the account still matches')
    assert.equal(lower.service.pairing.keysFor(upper.service.nodeId), null)

    const announce = upper.service.pairing.makeAnnounce()
    lower.service.pairing.acceptAnnounce(announce, '127.0.0.1', `http://127.0.0.1:${upper.service.port}`)
    await lower.service.pairing.autoSweepNow()
    assert.equal(lower.service.pairing.keysFor(upper.service.nodeId), null, 'the sweep must skip suppressed nodes')

    // A human approval clears the suppression.
    await lower.service.approvePairing(again.requestId)
    assert.notEqual(lower.service.pairing.keysFor(upper.service.nodeId), null)
    const settled = await lower.service.pairingState()
    assert.equal(settled.autoPair.suppressed.length, 0)
    assert.equal(settled.paired[0].pairedBy, 'approval')
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('setAutoPair toggles the shortcut at runtime and can expire back to the configured policy', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auto-toggle-'))
  const a = await start(root, 'Toggle A', 'win32', { userId: ACCOUNT })
  const b = await start(root, 'Toggle B', 'darwin', { userId: ACCOUNT })
  try {
    const off = a.service.setAutoPair(false)
    assert.equal(off.autoPair, 'off')
    assert.equal(a.service.status().pairing.autoPairActive, false)
    const requested = await b.service.requestPairing(`http://127.0.0.1:${a.service.port}`)
    assert.equal(requested.status, 'pending')
    await a.service.rejectPairing(requested.requestId)
    // Let the initiator observe the rejection so its stale outgoing request clears.
    await b.service.pairingState()

    const on = a.service.setAutoPair(true)
    assert.equal(on.autoPair, 'account')
    const retried = await b.service.requestPairing(`http://127.0.0.1:${a.service.port}`)
    assert.equal(retried.status, 'paired')
    assert.equal(retried.pairedBy, 'account')

    const windowed = a.service.setAutoPair(true, 1)
    assert.equal(typeof windowed.pausedUntil, 'number')
    assert.equal(a.service.setAutoPair(false).autoPair, 'off')
    assert.equal(a.service.status().pairing.autoPairActive, false)
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('check_network reports the account anchor without weakening the readiness verdict', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-auto-check-'))
  const a = await start(root, 'Check A', 'win32', { userId: ACCOUNT })
  const b = await start(root, 'Check B', 'darwin', { userId: ACCOUNT })
  try {
    const before = await a.service.checkNetwork()
    const anchor = before.checks.find((check) => check.id === 'account_anchor')
    assert.ok(anchor, 'the account anchor must be reported')
    assert.equal(anchor.status, 'pass')
    assert.match(anchor.detail, /pairs itself without a click/)
    assert.equal(anchor.data.accountLabel, b.service.status().pairing.accountLabel)
    assert.equal(before.facts.autoPair.privateOnly, true)
    assert.equal(before.facts.autoPair.policy, 'account')

    const signedOut = new FakeHarness(root)
    const c = new MeshService({
      ctx: signedOut,
      platform: 'linux',
      config: {
        name: 'Check C',
        dataDir: path.join(root, 'check-c-data'),
        workspaceRoot: path.join(root, 'check-c-work'),
        discovery: false,
        host: '127.0.0.1',
        port: 0,
      },
    })
    await c.init()
    try {
      const result = await c.checkNetwork()
      const check = result.checks.find((item) => item.id === 'account_anchor')
      assert.equal(check.status, 'info', 'a missing account service must never fail the check')
    } finally {
      await c.dispose()
    }
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})
