import test from 'node:test'
import assert from 'node:assert/strict'
import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFileSync } from 'node:child_process'
import { MeshService } from '../src/meshService.js'
import { FakeHarness } from './fakeHarness.mjs'

const PASSPHRASE = 'git-mode-shared-passphrase-2026'

function runGit(cwd, args) {
  return execFileSync('git', ['-C', cwd, ...args], {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  }).trim()
}

function readText(file) {
  return fs.readFileSync(file, 'utf8').replaceAll('\r\n', '\n')
}

function initRepo(dir) {
  fs.mkdirSync(dir, { recursive: true })
  runGit(dir, ['init', '-b', 'main'])
  runGit(dir, ['config', 'user.name', 'LAN Mesh Test'])
  runGit(dir, ['config', 'user.email', 'lanmesh-test@example.invalid'])
}

function commitFile(repo, file, content, message) {
  fs.mkdirSync(path.dirname(path.join(repo, file)), { recursive: true })
  fs.writeFileSync(path.join(repo, file), content)
  runGit(repo, ['add', '-A'])
  runGit(repo, ['commit', '-m', message])
  return runGit(repo, ['rev-parse', 'HEAD'])
}

async function startNode(root, name, platform) {
  const dataDir = path.join(root, `${name}-data`)
  const harness = new FakeHarness(root)
  const service = new MeshService({
    ctx: harness,
    platform,
    config: {
      name,
      dataDir,
      workspaceRoot: path.join(root, `workspaces-${name}`),
      discovery: false,
      pairing: false,
      host: '127.0.0.1',
      port: 0,
      rpcTimeoutMs: 5000,
      pushTimeoutMs: 15000,
      maxArchiveBytes: 48 * 1024 * 1024,
    },
  })
  await service.init()
  await service.setSecret(PASSPHRASE)
  return { harness, service, dataDir }
}

test('initiator-hosted Git mode supports clone, parallel branches, push, pull, fast-forward, and rejects non-fast-forward', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-git-mode-'))
  const hostProject = path.join(root, 'windows-app')
  initRepo(hostProject)
  commitFile(hostProject, 'README.md', 'base project\n', 'Initial commit')
  const a = await startNode(root, 'Host Windows', 'win32')
  const b = await startNode(root, 'Peer Mac', 'darwin')
  try {
    const paired = await a.service.addPeer(`http://127.0.0.1:${b.service.port}`)
    assert.equal(paired.mutual, true)

    const hosted = await a.service.gitHost({ sourceDir: hostProject, projectName: 'shared-app' }, root)
    assert.equal(hosted.status, 'hosted')
    assert.match(hosted.repoId, /^git-[a-f0-9]{16}$/)
    assert.equal(hosted.branch, 'main')
    assert.equal(hosted.worktreeDirty, false)
    assert.equal(fs.existsSync(hosted.hostedPath), true)
    assert.equal(runGit(hosted.hostedPath, ['rev-parse', 'refs/heads/main']), hosted.head)
    assert.equal(runGit(hostProject, ['remote', 'get-url', 'lanmesh-host']), hosted.hostedPath)
    assert.equal(a.service.store.get().gitRepos[hosted.repoId].hostNodeId, a.service.nodeId)
    assert.equal(a.service.store.get().gitWorkspaces[hosted.repoId].isHost, true)

    // Peer creates its own independent local workspace by cloning the initiator-hosted repo.
    const cloned = await b.service.gitClone({ node: 'Host Windows', repoId: hosted.repoId }, root)
    assert.equal(cloned.status, 'cloned')
    assert.equal(cloned.branch, 'main')
    assert.equal(cloned.hostNodeId, a.service.nodeId)
    assert.notEqual(cloned.workspacePath, hostProject)
    assert.equal(readText(path.join(cloned.workspacePath, 'README.md')), 'base project\n')
    assert.equal(b.harness.workspaceRegistry.workspaces.size, 1)
    assert.equal([...b.harness.workspaceRegistry.workspaces.values()][0].path, fs.realpathSync(cloned.workspacePath))
    assert.equal(runGit(cloned.workspacePath, ['rev-parse', '--abbrev-ref', 'HEAD']), 'main')
    runGit(cloned.workspacePath, ['config', 'user.name', 'LAN Mesh Peer'])
    runGit(cloned.workspacePath, ['config', 'user.email', 'lanmesh-peer@example.invalid'])

    // Peer works on a separate branch and pushes it to the initiator's hosted bare repo.
    runGit(cloned.workspacePath, ['switch', '-c', 'mac/native'])
    const macTip = commitFile(cloned.workspacePath, 'mac/native.swift', 'print("macOS")\n', 'Add macOS implementation')
    const peerPush = await b.service.gitPush({ repoId: hosted.repoId }, root)
    assert.equal(peerPush.status, 'pushed')
    assert.equal(peerPush.branch, 'mac/native')
    assert.equal(peerPush.tip, macTip)
    assert.ok(peerPush.bundleBytes > 0)
    assert.equal(runGit(hosted.hostedPath, ['rev-parse', 'refs/heads/mac/native']), macTip)
    assert.equal(fs.existsSync(path.join(hostProject, 'mac/native.swift')), false)

    // Initiator pulls the peer's branch as a remote-tracking ref, then integrates it with normal Git.
    const fetchedBranch = await a.service.gitPull({ repoId: hosted.repoId, branch: 'mac/native' }, root)
    assert.equal(fetchedBranch.status, 'fetched')
    assert.equal(fetchedBranch.remoteRef, 'refs/remotes/lanmesh/mac/native')
    assert.equal(fetchedBranch.remoteSha, macTip)
    assert.equal(fs.existsSync(path.join(hostProject, 'mac/native.swift')), false)
    runGit(hostProject, ['merge', '--no-ff', 'refs/remotes/lanmesh/mac/native', '-m', 'Merge mac/native into main'])
    assert.equal(fs.existsSync(path.join(hostProject, 'mac/native.swift')), true)
    const hostPush = await a.service.gitPush({ repoId: hosted.repoId }, root)
    assert.equal(hostPush.status, 'pushed')
    assert.equal(hostPush.branch, 'main')

    // Peer switches to main and fast-forwards from the hosted repo.
    runGit(cloned.workspacePath, ['switch', 'main'])
    const peerPull = await b.service.gitPull({ repoId: hosted.repoId }, root)
    assert.equal(peerPull.status, 'pulled')
    assert.equal(peerPull.previousHead, cloned.head)
    assert.equal(readText(path.join(cloned.workspacePath, 'mac/native.swift')), 'print("macOS")\n')

    // Both hosts edit main concurrently: the second push is rejected (no overwrite).
    const hostTip = commitFile(hostProject, 'windows-only.txt', 'from Windows\n', 'Windows-only change')
    assert.equal((await a.service.gitPush({ repoId: hosted.repoId }, root)).tip, hostTip)
    const peerTip = commitFile(cloned.workspacePath, 'mac-only.txt', 'from Mac\n', 'Mac-only change')
    await assert.rejects(
      () => b.service.gitPush({ repoId: hosted.repoId }, root),
      (error) => error.code === 'non_fast_forward' && /not a fast-forward/i.test(error.message),
    )
    assert.equal(runGit(hosted.hostedPath, ['rev-parse', 'refs/heads/main']), hostTip)
    assert.equal(fs.existsSync(path.join(cloned.workspacePath, 'windows-only.txt')), false)

    // Pull fetches the other side's main without overwriting local work; histories are reported as diverged.
    const diverged = await b.service.gitPull({ repoId: hosted.repoId }, root)
    assert.equal(diverged.status, 'diverged')
    assert.equal(diverged.remoteSha, hostTip)
    assert.equal(diverged.head, peerTip)
    assert.equal(readText(path.join(cloned.workspacePath, 'mac-only.txt')), 'from Mac\n')
    assert.equal(fs.existsSync(path.join(cloned.workspacePath, 'windows-only.txt')), false)

    // Local Git merge integrates both sides; the resulting merge commit is then fast-forward pushed.
    runGit(cloned.workspacePath, ['merge', '--no-edit', 'refs/remotes/lanmesh/main'])
    const mergedTip = runGit(cloned.workspacePath, ['rev-parse', 'HEAD'])
    assert.equal(readText(path.join(cloned.workspacePath, 'windows-only.txt')), 'from Windows\n')
    assert.equal(readText(path.join(cloned.workspacePath, 'mac-only.txt')), 'from Mac\n')
    const mergedPush = await b.service.gitPush({ repoId: hosted.repoId }, root)
    assert.equal(mergedPush.status, 'pushed')
    assert.equal(mergedPush.tip, mergedTip)
    const hostPull = await a.service.gitPull({ repoId: hosted.repoId }, root)
    assert.equal(hostPull.status, 'pulled')
    assert.equal(readText(path.join(hostProject, 'mac-only.txt')), 'from Mac\n')

    // A dirty worktree is protected: pull fetches and reports fast-forward availability without touching files.
    const newerHostTip = commitFile(hostProject, 'host-newer.txt', 'newer\n', 'Another Windows change')
    assert.equal((await a.service.gitPush({ repoId: hosted.repoId }, root)).tip, newerHostTip)
    runGit(cloned.workspacePath, ['switch', 'main'])
    fs.writeFileSync(path.join(cloned.workspacePath, 'mac-only.txt'), 'uncommitted local edit\n')
    const protectedPull = await b.service.gitPull({ repoId: hosted.repoId }, root)
    assert.equal(protectedPull.status, 'fetched')
    assert.equal(protectedPull.canFastForward, true)
    assert.equal(protectedPull.worktreeDirty, true)
    assert.equal(readText(path.join(cloned.workspacePath, 'mac-only.txt')), 'uncommitted local edit\n')
    assert.equal(fs.existsSync(path.join(cloned.workspacePath, 'host-newer.txt')), false)
    await assert.rejects(
      () => b.service.gitPush({ repoId: hosted.repoId }, root),
      (error) => error.code === 'non_fast_forward',
    )

    // After resolving the dirty state, pull fast-forwards normally.
    runGit(cloned.workspacePath, ['restore', 'mac-only.txt'])
    const cleanPull = await b.service.gitPull({ repoId: hosted.repoId }, root)
    assert.equal(cleanPull.status, 'pulled')
    assert.equal(readText(path.join(cloned.workspacePath, 'host-newer.txt')), 'newer\n')
  } finally {
    await a.service.dispose()
    await b.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})

test('git_host requires a committed Git repository and reports uncommitted files without auto-committing them', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-git-mode-errors-'))
  const plain = path.join(root, 'not-a-repo')
  fs.mkdirSync(plain, { recursive: true })
  fs.writeFileSync(path.join(plain, 'a.txt'), 'hello\n')
  const a = await startNode(root, 'Git Guard', 'win32')
  try {
    await assert.rejects(
      () => a.service.gitHost({ sourceDir: plain }, root),
      (error) => error.code === 'not_git_repo',
    )
    const repoDir = path.join(root, 'empty-repo')
    initRepo(repoDir)
    await assert.rejects(
      () => a.service.gitHost({ sourceDir: repoDir }, root),
      (error) => error.code === 'no_git_commits',
    )
    commitFile(repoDir, 'tracked.txt', 'committed\n', 'Initial commit')
    fs.writeFileSync(path.join(repoDir, 'uncommitted.txt'), 'not committed\n')
    const hosted = await a.service.gitHost({ sourceDir: repoDir }, root)
    assert.equal(hosted.status, 'hosted')
    assert.equal(hosted.worktreeDirty, true)
    assert.match(hosted.warning, /uncommitted changes/i)
    assert.equal(readText(path.join(repoDir, 'uncommitted.txt')), 'not committed\n')
    // Only the committed history is in the hosted repo.
    const tree = runGit(hosted.hostedPath, ['ls-tree', '-r', '--name-only', 'refs/heads/main'])
    assert.match(tree, /tracked\.txt/)
    assert.equal(tree.includes('uncommitted.txt'), false)
  } finally {
    await a.service.dispose()
    fs.rmSync(root, { recursive: true, force: true })
  }
})
