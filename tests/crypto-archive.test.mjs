import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { randomBytes } from 'node:crypto'
import { deriveKeys, open, seal, signRequest, verifyRequest } from '../src/crypto.js'
import { buildBundle, decodeBundle, manifestToBaseline, safeResolve } from '../src/archive.js'
import { applySnapshot } from '../src/sync.js'
import { makeBeacon, validateBeacon } from '../src/transport.js'

function tempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix))
}

test('AES-GCM sealing authenticates data and its request context', () => {
  const keys = deriveKeys('a sufficiently long mesh passphrase')
  const packet = seal(keys, { action: 'info', n: 42 }, 'aad-one')
  assert.deepEqual(open(keys, packet, 'aad-one'), { action: 'info', n: 42 })
  assert.throws(() => open(keys, packet, 'aad-two'), /could not be authenticated/)
  const tampered = Buffer.from(packet)
  tampered[tampered.length - 1] ^= 1
  assert.throws(() => open(keys, tampered, 'aad-one'), /could not be authenticated/)
  assert.throws(() => open(deriveKeys('another sufficiently long passphrase'), packet, 'aad-one'))
})

test('request signatures bind method, path, timestamp, nonce, node, and body hash', () => {
  const keys = deriveKeys('another sufficiently long mesh passphrase')
  const parts = { method: 'POST', path: '/v1/rpc', timestamp: '1234567890123', nonce: 'abcdefghijklmnop', nodeId: 'node-abcdef', bodyHash: 'a'.repeat(64) }
  const signature = signRequest(keys, parts)
  assert.equal(verifyRequest(keys, parts, signature), true)
  assert.equal(verifyRequest(keys, { ...parts, bodyHash: 'b'.repeat(64) }, signature), false)
  assert.equal(verifyRequest(keys, { ...parts, nonce: 'zzzzzzzzzzzzzzzz' }, signature), false)
  assert.equal(verifyRequest(keys, parts, signature + 'x'), false)
})

test('signed discovery beacons reject wrong keys and stale timestamps', () => {
  const keys = deriveKeys('one mesh passphrase')
  const now = 1_800_000_000_000
  const beacon = makeBeacon(keys, { nodeId: 'node-abcdef', name: 'Mac Book', platform: 'darwin', port: 47821 }, now)
  assert.equal(validateBeacon(keys, beacon, now).port, 47821)
  assert.equal(validateBeacon(deriveKeys('a different passphrase'), beacon, now), null)
  assert.equal(validateBeacon(keys, beacon, now + 121_000), null)
  assert.equal(validateBeacon(keys, { ...beacon, port: 9999 }, now), null)
})

test('bundle round-trips binary files, preserves modes, and detects tampering', () => {
  const root = tempDir('dsh-mesh-bundle-')
  try {
    fs.mkdirSync(path.join(root, 'src'))
    fs.writeFileSync(path.join(root, 'src', '你好.js'), 'export const 你好 = "world"\n')
    fs.writeFileSync(path.join(root, 'data.bin'), Buffer.from([0, 1, 2, 255, 128, 127]))
    const built = buildBundle(root, { useGit: false })
    assert.equal(built.stats.fileCount, 2)
    assert.equal(built.stats.omittedSensitive, 0)
    const decoded = decodeBundle(built.archive)
    assert.equal(decoded.manifest.length, 2)
    assert.equal(decoded.files.get('src/你好.js').toString('utf8'), 'export const 你好 = "world"\n')
    assert.deepEqual([...decoded.files.get('data.bin')], [0, 1, 2, 255, 128, 127])
    const tampered = Buffer.from(built.archive)
    tampered[tampered.length - 8] ^= 0xff
    assert.throws(() => decodeBundle(tampered), /checksum failed|not valid gzip|invalid/i)
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('bundles omit dependency dirs, symlinks, and credential-like files', () => {
  const root = tempDir('dsh-mesh-omit-')
  try {
    for (const dir of ['src', 'node_modules/pkg', '.git', '.hidden-cache']) {
      fs.mkdirSync(path.join(root, dir), { recursive: true })
    }
    fs.writeFileSync(path.join(root, 'src', 'main.js'), 'console.log("ok")\n')
    fs.writeFileSync(path.join(root, 'node_modules', 'pkg', 'index.js'), 'module.exports = 1\n')
    fs.writeFileSync(path.join(root, '.git', 'config'), 'secret-ish metadata\n')
    fs.writeFileSync(path.join(root, '.env'), 'API_KEY=do-not-send\n')
    fs.writeFileSync(path.join(root, '.env.example'), 'API_KEY=\n')
    fs.writeFileSync(path.join(root, 'private.key'), 'PRIVATE KEY\n')
    fs.writeFileSync(path.join(root, 'cert.pem'), 'CERT\n')
    fs.writeFileSync(path.join(root, '.npmrc'), '//registry/:_authToken=secret\n')
    fs.writeFileSync(path.join(root, 'credentials.json'), '{"token":"secret"}\n')
    fs.writeFileSync(path.join(root, 'keep.txt'), 'hello\n')
    fs.writeFileSync(path.join(root, 'cache.bin'), randomBytes(64))
    let symlinkCreated = false
    try {
      fs.symlinkSync(path.join(root, 'keep.txt'), path.join(root, 'link.txt'), 'file')
      symlinkCreated = true
    } catch (error) {
      // Windows without Developer Mode denies test symlink creation.
      if (error.code !== 'EPERM') throw error
    }
    fs.writeFileSync(path.join(root, 'local.tmp'), 'excluded by pattern\n')
    const built = buildBundle(root, { useGit: false, exclude: ['*.tmp'] })
    const paths = built.manifest.map((entry) => entry.path).sort()
    assert.deepEqual(paths, ['.env.example', 'cache.bin', 'keep.txt', 'src/main.js'])
    assert.equal(built.stats.omittedSensitive, 5)
    assert.equal(built.stats.omittedSymlinks, symlinkCreated ? 1 : 0)
    for (const forbidden of ['node_modules/pkg/index.js', '.env', 'private.key', 'cert.pem', 'link.txt', '.git/config']) {
      assert.equal(paths.includes(forbidden), false)
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('relative path validation blocks traversal and drive-letter paths', () => {
  const root = tempDir('dsh-mesh-path-')
  try {
    assert.equal(safeResolve(root, 'src/a.js'), path.resolve(root, 'src', 'a.js'))
    for (const bad of ['../escape.txt', 'a/../../escape.txt', '/absolute', 'C:\\Windows\\x', 'C:/Windows/x', 'a//b', 'a/./b']) {
      assert.throws(() => safeResolve(root, bad), /Unsafe|escapes|invalid|unsafe/i, bad)
    }
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('three-way snapshot reconciliation handles clean updates, conflicts, backups, and deletions', () => {
  const base = tempDir('dsh-mesh-sync-base-')
  const target = tempDir('dsh-mesh-sync-target-')
  try {
    fs.mkdirSync(path.join(base, 'src'), { recursive: true })
    fs.writeFileSync(path.join(base, 'src', 'app.js'), 'version 1\n')
    fs.writeFileSync(path.join(base, 'old.txt'), 'old\n')
    const first = buildBundle(base, { useGit: false })
    const decoded = decodeBundle(first.archive)
    const applied = applySnapshot(target, decoded, {})
    assert.equal(applied.status, 'applied')
    assert.equal(fs.readFileSync(path.join(target, 'src', 'app.js'), 'utf8'), 'version 1\n')
    assert.equal(fs.readFileSync(path.join(target, 'old.txt'), 'utf8'), 'old\n')
    const baseline = applied.newBaseline

    // Remote-only edit is a clean update.
    fs.writeFileSync(path.join(base, 'src', 'app.js'), 'version 2\n')
    fs.unlinkSync(path.join(base, 'old.txt'))
    fs.writeFileSync(path.join(base, 'new.txt'), 'new\n')
    const second = decodeBundle(buildBundle(base, { useGit: false }).archive)
    const updated = applySnapshot(target, second, baseline)
    assert.equal(updated.status, 'applied')
    assert.equal(fs.readFileSync(path.join(target, 'src', 'app.js'), 'utf8'), 'version 2\n')
    assert.equal(fs.existsSync(path.join(target, 'old.txt')), false)
    assert.equal(fs.readFileSync(path.join(target, 'new.txt'), 'utf8'), 'new\n')

    // Both sides edit the same file: abort must leave the target byte-for-byte unchanged.
    fs.writeFileSync(path.join(base, 'src', 'app.js'), 'version 3 from sender\n')
    fs.writeFileSync(path.join(target, 'src', 'app.js'), 'local edit on target\n')
    const third = decodeBundle(buildBundle(base, { useGit: false }).archive)
    const aborted = applySnapshot(target, third, updated.newBaseline, { onConflict: 'abort' })
    assert.equal(aborted.status, 'conflict')
    assert.equal(aborted.newBaseline, null)
    assert.equal(fs.readFileSync(path.join(target, 'src', 'app.js'), 'utf8'), 'local edit on target\n')
    assert.equal(aborted.conflicts[0].path, 'src/app.js')

    const kept = applySnapshot(target, third, updated.newBaseline, { onConflict: 'keep_local' })
    assert.equal(kept.status, 'conflict')
    assert.equal(fs.readFileSync(path.join(target, 'src', 'app.js'), 'utf8'), 'local edit on target\n')
    assert.equal(kept.newBaseline['src/app.js'], updated.newBaseline['src/app.js'])

    const backupParent = tempDir('dsh-mesh-sync-backup-')
    try {
      const overwritten = applySnapshot(target, third, updated.newBaseline, { onConflict: 'overwrite', backupParent })
      assert.equal(overwritten.status, 'applied')
      assert.equal(fs.readFileSync(path.join(target, 'src', 'app.js'), 'utf8'), 'version 3 from sender\n')
      assert.ok(overwritten.backupDir)
      assert.equal(fs.readFileSync(path.join(overwritten.backupDir, 'src', 'app.js'), 'utf8'), 'local edit on target\n')
      assert.deepEqual(overwritten.overwritten, ['src/app.js'])
    } finally {
      fs.rmSync(backupParent, { recursive: true, force: true })
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true })
    fs.rmSync(target, { recursive: true, force: true })
  }
})

test('retainAbsent stops a limited pull from deleting a tracked file it omitted', () => {
  const root = tempDir('dsh-mesh-retain-')
  try {
    fs.writeFileSync(path.join(root, 'big.bin'), 'local big file\n')
    const baseline = { 'big.bin': 'known-old-hash' }
    const applied = applySnapshot(root, { manifest: [], files: new Map() }, baseline, { retainAbsent: new Set(['big.bin']) })
    assert.equal(applied.status, 'applied')
    assert.equal(fs.readFileSync(path.join(root, 'big.bin'), 'utf8'), 'local big file\n')
    assert.equal(applied.newBaseline['big.bin'], 'known-old-hash')
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('snapshot application never writes through a symlinked directory', (t) => {
  const root = tempDir('dsh-mesh-symlink-root-')
  const outside = tempDir('dsh-mesh-symlink-outside-')
  try {
    let linked = false
    try {
      fs.symlinkSync(outside, path.join(root, 'linked'), 'dir')
      linked = true
    } catch (error) {
      if (error.code !== 'EPERM') throw error
    }
    if (!linked) {
      t.skip('Creating directory symlinks is not permitted on this Windows configuration.')
      return
    }
    const data = Buffer.from('should not escape\n')
    const incoming = {
      manifest: [{ path: 'linked/escape.txt', size: data.length, sha256: '0'.repeat(64), mode: 0o644 }],
      files: new Map([['linked/escape.txt', data]]),
    }
    const result = applySnapshot(root, incoming, {})
    assert.equal(result.status, 'conflict')
    assert.equal(result.conflicts[0].path, 'linked/escape.txt')
    assert.equal(fs.existsSync(path.join(outside, 'escape.txt')), false)
  } finally {
    fs.rmSync(root, { recursive: true, force: true })
    fs.rmSync(outside, { recursive: true, force: true })
  }
})
