import fs from 'node:fs'
import os from 'node:os'
import path from 'node:path'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { MeshError } from './errors.js'
import { sha256Hex } from './crypto.js'

const execFileAsync = promisify(execFile)
const REPO_ID = /^git-[a-f0-9]{8,32}$/
const BRANCH = /^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$/
const SHA40 = /^[0-9a-f]{40}$/i

async function git(cwd, args, options = {}) {
  try {
    const result = await execFileAsync('git', ['-C', cwd, ...args], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: options.timeoutMs ?? 60_000,
      maxBuffer: 128 * 1024 * 1024,
      env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
    })
    return { code: 0, stdout: String(result.stdout ?? ''), stderr: String(result.stderr ?? '') }
  } catch (error) {
    return {
      code: typeof error?.code === 'number' ? error.code : 1,
      stdout: String(error?.stdout ?? ''),
      stderr: String(error?.stderr ?? error?.message ?? ''),
    }
  }
}

function fail(res, code, message, details) {
  const info = (res?.stderr || res?.stdout || '').trim().slice(0, 800)
  throw new MeshError(code, `${message}${info ? ` ${info}` : ''}`, details)
}

function cleanBranch(value) {
  const branch = String(value ?? '').trim()
  if (
    !BRANCH.test(branch)
    || branch.includes('..')
    || branch.includes('//')
    || branch.endsWith('.')
    || branch.endsWith('/')
    || branch.endsWith('.lock')
  ) {
    throw new MeshError('invalid_branch', 'branch must be a plain Git branch name such as main, mac/native, or feature/build.')
  }
  return branch
}

function safeName(value) {
  const name = String(value ?? '')
    .replace(/[\x00-\x1f\x7f]/g, ' ')
    .replace(/[\\/:*?"<>|]/g, '-')
    .replace(/\s+/g, ' ')
    .trim()
    .replace(/^\.+|\.+$/g, '')
    .slice(0, 60)
  return name || 'git-project'
}

function cleanRelativeBranchRef(ref) {
  if (typeof ref !== 'string' || !/^refs\/(heads|tags)\/[A-Za-z0-9._/-]+$/.test(ref) || ref.includes('..')) {
    throw new MeshError('invalid_git_ref', 'Git ref must be a branch or tag under refs/heads or refs/tags.')
  }
  return ref
}

/**
 * Initiator-hosted Git mode. Every local working copy is an ordinary Git
 * repository; commits travel over the plugin's authenticated, encrypted RPC
 * as standard Git bundles. No SSH server, Git daemon, GitHub, or public
 * network is required.
 */
export class GitMode {
  constructor(options) {
    this.service = options.service
    this.rpcToPeer = options.rpcToPeer
    this.resolvePeer = options.resolvePeer
    this.registerWorkspace = options.registerWorkspace
  }

  get config() {
    return this.service.config
  }

  get data() {
    const data = this.service.store.get()
    if (!data.gitRepos) data.gitRepos = {}
    if (!data.gitWorkspaces) data.gitWorkspaces = {}
    return data
  }

  async #realDirectory(cwd, requested) {
    const candidate = requested ? path.resolve(cwd, requested) : path.resolve(cwd)
    let stat
    try { stat = fs.statSync(candidate) } catch {}
    if (!stat?.isDirectory()) throw new MeshError('source_not_found', `Directory does not exist: ${candidate}`)
    return fs.realpathSync(candidate)
  }

  #assertSafeTarget(targetDir) {
    const resolved = path.resolve(targetDir)
    if (path.dirname(resolved) === resolved) throw new MeshError('invalid_target_dir', 'targetDir cannot be a filesystem root.')
    if (resolved.toLowerCase() === os.homedir().toLowerCase()) throw new MeshError('invalid_target_dir', 'targetDir cannot be the home directory itself.')
    for (const root of [this.config.dataDir, this.config.dshHome]) {
      const rel = path.relative(path.resolve(root), resolved)
      if (rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel))) {
        throw new MeshError('protected_target_dir', 'targetDir cannot be inside DSH_HOME or the LAN Mesh data directory.')
      }
    }
  }

  #hostedRepo(repoId) {
    if (typeof repoId !== 'string' || !REPO_ID.test(repoId)) {
      throw new MeshError('git_repo_required', 'A valid repoId returned by git_host is required.')
    }
    const repo = this.data.gitRepos[repoId]
    if (!repo || repo.hostNodeId !== this.service.nodeId) {
      throw new MeshError('git_repo_not_found', `No Git repository ${repoId} is hosted on ${this.service.nodeName}.`)
    }
    if (!fs.existsSync(repo.barePath)) throw new MeshError('git_repo_missing', `Hosted Git repository directory is missing: ${repo.barePath}`)
    return repo
  }

  #localWorkspace(args) {
    const all = this.data.gitWorkspaces
    const repoId = typeof args.repoId === 'string' && args.repoId.trim() ? args.repoId.trim() : null
    if (repoId) {
      const found = all[repoId]
      if (!found) throw new MeshError('git_workspace_not_found', `No local Git workspace for ${repoId}. Run git_host on the initiator or git_clone on this node first.`)
      return found
    }
    const workspaces = Object.values(all)
    if (workspaces.length === 1) return workspaces[0]
    if (workspaces.length === 0) throw new MeshError('git_workspace_not_found', 'No Git workspace is recorded on this node. Run git_host (initiator) or git_clone (joining peer) first.')
    throw new MeshError('git_repo_required', 'More than one Git workspace exists here. Pass repoId to choose one.', {
      workspaces: workspaces.map((item) => ({ repoId: item.repoId, name: item.name, path: item.path, hostNodeId: item.hostNodeId })),
    })
  }

  async #refs(gitDir) {
    const res = await git(gitDir, ['for-each-ref', '--format=%(refname) %(objectname)', 'refs/heads', 'refs/tags'])
    if (res.code !== 0) return {}
    const refs = {}
    for (const line of res.stdout.split(/\r?\n/)) {
      const match = line.match(/^(\S+) ([0-9a-f]{40})$/)
      if (match) refs[match[1]] = match[2]
    }
    return refs
  }

  async #currentBranch(gitDir) {
    const res = await git(gitDir, ['symbolic-ref', '--quiet', '--short', 'HEAD'])
    return res.code === 0 ? res.stdout.trim() : null
  }

  async #isDirty(gitDir) {
    const res = await git(gitDir, ['status', '--porcelain'])
    return res.code === 0 && res.stdout.trim().length > 0
  }

  /** Create the initiating node's hosted bare repo and publish the current local branch into it. */
  async host(args, cwd) {
    const root = await this.#realDirectory(cwd, args.sourceDir)
    const inside = await git(root, ['rev-parse', '--is-inside-work-tree'])
    if (inside.code !== 0 || inside.stdout.trim() !== 'true') {
      throw new MeshError('not_git_repo', 'sourceDir is not a Git working tree. Initialize it with git init, add a .gitignore, and make a commit before git_host.')
    }
    const topRes = await git(root, ['rev-parse', '--show-toplevel'])
    if (topRes.code !== 0) fail(topRes, 'not_git_repo', 'Could not resolve the Git working tree root.')
    const top = fs.realpathSync(topRes.stdout.trim())
    const head = await git(top, ['rev-parse', '--verify', 'HEAD'])
    if (head.code !== 0) throw new MeshError('no_git_commits', 'The Git repository has no commits yet. Commit the initial files first, then run git_host again.')
    const current = await this.#currentBranch(top)
    if (!current) throw new MeshError('detached_head', 'HEAD is detached. Check out a branch before git_host.')
    const branch = cleanBranch(args.branch ? String(args.branch) : current)
    if (branch !== current) throw new MeshError('branch_mismatch', `git_host hosts the checked-out branch "${current}". Check out "${branch}" locally first.`)
    const name = safeName(args.projectName || path.basename(top))
    const repoId = `git-${sha256Hex(`${this.service.nodeId}\0${top}`).slice(0, 16)}`
    const barePath = path.join(this.config.dataDir, 'repos', `${repoId}.git`)
    fs.mkdirSync(path.dirname(barePath), { recursive: true })
    const fresh = !fs.existsSync(barePath)
    if (fresh) {
      const init = await git(path.dirname(barePath), ['init', '--bare', barePath])
      if (init.code !== 0) fail(init, 'git_host_failed', 'Could not create the hosted bare Git repository.')
      const sym = await git(barePath, ['symbolic-ref', 'HEAD', `refs/heads/${branch}`])
      if (sym.code !== 0) fail(sym, 'git_host_failed', 'Could not set the hosted default branch.')
    }
    // Remember a standard local remote so the initiator can also use normal Git commands.
    const remotes = await git(top, ['remote'])
    if (remotes.code === 0 && remotes.stdout.split(/\r?\n/).includes('lanmesh-host')) {
      await git(top, ['remote', 'set-url', 'lanmesh-host', barePath])
    } else {
      await git(top, ['remote', 'add', 'lanmesh-host', barePath])
    }
    const pushed = await git(top, ['push', barePath, `refs/heads/${branch}:refs/heads/${branch}`], { timeoutMs: this.config.pushTimeoutMs })
    if (pushed.code !== 0) {
      const nonFf = /non-fast-forward|fetch first|rejected/i.test(`${pushed.stderr}\n${pushed.stdout}`)
      fail(pushed, nonFf ? 'non_fast_forward' : 'git_host_failed', nonFf ? `The hosted "${branch}" branch has diverged from this working copy. Pull/merge first.` : 'Could not push the current branch to the hosted bare repository.')
    }
    const tip = (await git(barePath, ['rev-parse', `refs/heads/${branch}`])).stdout.trim()
    await git(top, ['update-ref', `refs/remotes/lanmesh/${branch}`, tip])
    const now = this.service.now()
    const dirty = await this.#isDirty(top)
    let repoRecord
    this.service.store.update((state) => {
      if (!state.gitRepos) state.gitRepos = {}
      if (!state.gitWorkspaces) state.gitWorkspaces = {}
      const oldRepo = state.gitRepos[repoId]
      const oldWorkspace = state.gitWorkspaces[repoId]
      repoRecord = {
        repoId,
        hostNodeId: this.service.nodeId,
        hostName: this.service.nodeName,
        name,
        branch,
        barePath,
        sourcePath: top,
        createdAt: oldRepo?.createdAt ?? now,
        updatedAt: now,
      }
      state.gitRepos[repoId] = repoRecord
      state.gitWorkspaces[repoId] = {
        repoId,
        hostNodeId: this.service.nodeId,
        hostName: this.service.nodeName,
        name,
        path: top,
        branch,
        isHost: true,
        workspaceId: oldWorkspace?.workspaceId ?? null,
        createdAt: oldWorkspace?.createdAt ?? now,
        updatedAt: now,
      }
    })
    return {
      status: 'hosted',
      repoId,
      name,
      branch,
      head: tip,
      hostNodeId: this.service.nodeId,
      hostName: this.service.nodeName,
      workspacePath: top,
      hostedPath: barePath,
      workspaceCreated: fresh,
      worktreeDirty: dirty,
      ...(dirty ? { warning: 'There are uncommitted changes. Only committed history was hosted; commit or stash them as needed.' } : {}),
    }
  }

  async #chooseRemoteRepo(peer, args) {
    let repoId = typeof args.repoId === 'string' && args.repoId.trim() ? args.repoId.trim() : null
    if (!repoId) {
      const listing = await this.rpcToPeer(peer, 'git.repos', {}, { timeoutMs: this.config.rpcTimeoutMs })
      const repos = Array.isArray(listing?.repos) ? listing.repos : []
      if (repos.length === 1) repoId = repos[0].repoId
      else if (repos.length === 0) throw new MeshError('git_repo_not_found', `${peer.name} is not hosting any LAN Mesh Git repository yet.`)
      else throw new MeshError('git_repo_required', `${peer.name} hosts more than one repository. Pass repoId.`, { repos })
    }
    const info = await this.rpcToPeer(peer, 'git.repoInfo', { repoId }, { timeoutMs: this.config.rpcTimeoutMs })
    return { repoId, info }
  }

  /** Joining peer creates its own local clone/workspace from the initiator's hosted repo. */
  async clone(peer, args, cwd) {
    const { repoId, info } = await this.#chooseRemoteRepo(peer, args)
    const branch = cleanBranch(args.branch || info.branch || 'main')
    if (!info.refs || !info.refs[`refs/heads/${branch}`]) {
      throw new MeshError('remote_branch_not_found', `${peer.name} has no branch "${branch}" in ${repoId}.`, { branches: Object.keys(info.refs ?? {}).filter((ref) => ref.startsWith('refs/heads/')).map((ref) => ref.slice(11)) })
    }
    const name = safeName(args.projectName || info.name)
    let targetDir
    if (args.targetDir && String(args.targetDir).trim()) {
      const raw = String(args.targetDir).trim()
      if (!path.isAbsolute(raw)) throw new MeshError('invalid_target_dir', 'targetDir must be an absolute path on this computer.')
      targetDir = path.resolve(raw)
      this.#assertSafeTarget(targetDir)
    } else {
      targetDir = path.join(this.config.workspaceRoot, `${name}-${repoId.slice(4, 12)}`)
    }
    let existed = false
    if (fs.existsSync(targetDir)) {
      if (!fs.statSync(targetDir).isDirectory() || fs.readdirSync(targetDir).length > 0) {
        throw new MeshError('target_not_empty', `Target directory already exists and is not empty: ${targetDir}`)
      }
      existed = true
    }
    const parent = path.dirname(targetDir)
    fs.mkdirSync(parent, { recursive: true })
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-lanmesh-git-clone-'))
    let initialized = false
    try {
      const init = await git(parent, ['init', '-b', branch, targetDir])
      if (init.code !== 0) fail(init, 'git_clone_failed', 'Could not initialize the local Git workspace.')
      initialized = true
      const bundle = await this.rpcToPeer(peer, 'git.bundle', { repoId, all: true }, { timeoutMs: this.config.pushTimeoutMs })
      if (!bundle || bundle.empty || typeof bundle.bundleBase64 !== 'string') throw new MeshError('git_bundle_empty', 'The peer returned no Git history to clone.')
      const bundleFile = path.join(tempDir, 'repo.bundle')
      fs.writeFileSync(bundleFile, Buffer.from(bundle.bundleBase64, 'base64'))
      const fetched = await git(targetDir, ['fetch', bundleFile, '+refs/heads/*:refs/remotes/lanmesh/*'], { timeoutMs: this.config.pushTimeoutMs })
      if (fetched.code !== 0) fail(fetched, 'git_clone_failed', 'Could not import Git objects from the peer bundle.')
      const checkout = await git(targetDir, ['checkout', '-B', branch, `refs/remotes/lanmesh/${branch}`])
      if (checkout.code !== 0) fail(checkout, 'git_clone_failed', `Could not check out branch ${branch}.`)
      let workspaceId = null
      const workspace = await this.registerWorkspace?.(targetDir, `${peer.name} / ${name}`)
      if (workspace?.id) workspaceId = workspace.id
      const canonical = fs.realpathSync(targetDir)
      const tip = info.refs[`refs/heads/${branch}`]
      const now = this.service.now()
      this.service.store.update((state) => {
        if (!state.gitWorkspaces) state.gitWorkspaces = {}
        state.gitWorkspaces[repoId] = {
          repoId,
          hostNodeId: peer.nodeId,
          hostName: peer.name,
          name,
          path: canonical,
          branch,
          isHost: false,
          workspaceId,
          createdAt: now,
          updatedAt: now,
        }
      })
      return {
        status: 'cloned',
        repoId,
        name,
        branch,
        head: tip,
        hostNodeId: peer.nodeId,
        hostName: peer.name,
        workspacePath: canonical,
        workspaceId,
        fileCount: bundle.size ?? null,
      }
    } catch (error) {
      if (initialized) {
        try { fs.rmSync(targetDir, { recursive: true, force: true }) } catch {}
      }
      throw error
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true })
      if (existed && !fs.existsSync(targetDir)) {
        try { fs.mkdirSync(targetDir, { recursive: true }) } catch {}
      }
    }
  }

  /** Push committed local branch history to the initiator's hosted bare repo. */
  async push(args, cwd) {
    const ws = this.#localWorkspace(args)
    if (!fs.existsSync(ws.path)) throw new MeshError('git_workspace_missing', `Local Git workspace is missing: ${ws.path}`)
    const current = await this.#currentBranch(ws.path)
    const branch = cleanBranch(args.branch || current)
    const headRes = await git(ws.path, ['rev-parse', '--verify', `refs/heads/${branch}`])
    if (headRes.code !== 0) throw new MeshError('local_branch_not_found', `Local branch "${branch}" does not exist in ${ws.path}.`)
    const tip = headRes.stdout.trim()
    const dirty = await this.#isDirty(ws.path)
    const repoId = ws.repoId
    if (ws.hostNodeId === this.service.nodeId) {
      const repo = this.#hostedRepo(repoId)
      const pushed = await git(ws.path, ['push', repo.barePath, `refs/heads/${branch}:refs/heads/${branch}`], { timeoutMs: this.config.pushTimeoutMs })
      if (pushed.code !== 0) {
        const nonFf = /non-fast-forward|fetch first|rejected/i.test(`${pushed.stderr}\n${pushed.stdout}`)
        fail(pushed, nonFf ? 'non_fast_forward' : 'git_push_failed', nonFf ? `Push of "${branch}" was rejected because the hosted branch is ahead. Pull and merge first.` : `Could not push "${branch}" to the hosted repository.`)
      }
      await git(ws.path, ['update-ref', `refs/remotes/lanmesh/${branch}`, tip])
      this.service.store.update((state) => { const repoState = state.gitRepos?.[repoId]; if (repoState) repoState.updatedAt = this.service.now() })
      return {
        status: 'pushed', repoId, branch, tip, hostNodeId: ws.hostNodeId, hostName: ws.hostName, worktreeDirty: dirty,
        ...(dirty ? { warning: 'Uncommitted changes were not pushed. Commit them before sharing.' } : {}),
      }
    }
    const peer = this.resolvePeer(ws.hostNodeId)
    const info = await this.rpcToPeer(peer, 'git.repoInfo', { repoId }, { timeoutMs: this.config.rpcTimeoutMs })
    const hostRefs = info.refs ?? {}
    const remoteRef = `refs/heads/${branch}`
    if (hostRefs[remoteRef] === tip) {
      await git(ws.path, ['update-ref', `refs/remotes/lanmesh/${branch}`, tip])
      return { status: 'up-to-date', repoId, branch, tip, hostNodeId: peer.nodeId, hostName: peer.name, worktreeDirty: dirty }
    }
    const haves = []
    for (const sha of new Set(Object.values(hostRefs))) {
      if (typeof sha !== 'string' || !SHA40.test(sha)) continue
      const exists = await git(ws.path, ['cat-file', '-e', `${sha}^{commit}`])
      if (exists.code === 0) haves.push(`^${sha}`)
    }
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-lanmesh-git-push-'))
    try {
      const bundleFile = path.join(tempDir, 'push.bundle')
      let created = await git(ws.path, ['bundle', 'create', bundleFile, `refs/heads/${branch}`, ...haves], { timeoutMs: this.config.pushTimeoutMs })
      if (created.code !== 0 && /Refusing to create empty bundle/i.test(`${created.stderr}\n${created.stdout}`)) {
        if (hostRefs[remoteRef] === tip) return { status: 'up-to-date', repoId, branch, tip, hostNodeId: peer.nodeId, hostName: peer.name, worktreeDirty: dirty }
        try { fs.rmSync(bundleFile, { force: true }) } catch {}
        created = await git(ws.path, ['bundle', 'create', bundleFile, `refs/heads/${branch}`], { timeoutMs: this.config.pushTimeoutMs })
      }
      if (created.code !== 0) fail(created, 'git_bundle_failed', 'Could not create a Git bundle from the local branch.')
      const bytes = fs.readFileSync(bundleFile)
      if (bytes.length > this.config.maxArchiveBytes) {
        throw new MeshError('git_bundle_too_large', `Git push bundle is ${bytes.length} bytes, above the ${this.config.maxArchiveBytes} byte limit. Raise maxArchiveBytes or push a smaller branch.`)
      }
      const remote = await this.rpcToPeer(peer, 'git.pushBundle', {
        repoId, branch, tip, bundleBase64: bytes.toString('base64'),
      }, { timeoutMs: this.config.pushTimeoutMs })
      await git(ws.path, ['update-ref', `refs/remotes/lanmesh/${branch}`, remote.tip || tip])
      return {
        status: 'pushed', repoId, branch, tip: remote.tip || tip, previousRemoteTip: remote.previousTip ?? null,
        hostNodeId: peer.nodeId, hostName: peer.name, bundleBytes: bytes.length, worktreeDirty: dirty,
        ...(dirty ? { warning: 'Uncommitted changes were not pushed. Commit them before sharing.' } : {}),
      }
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true })
    }
  }

  /** Fetch from the hosted repo; fast-forward the checked-out branch only when safe. */
  async pull(args, cwd) {
    const ws = this.#localWorkspace(args)
    if (!fs.existsSync(ws.path)) throw new MeshError('git_workspace_missing', `Local Git workspace is missing: ${ws.path}`)
    const current = await this.#currentBranch(ws.path)
    const branch = cleanBranch(args.branch || current)
    const repoId = ws.repoId
    let refs
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-lanmesh-git-pull-'))
    try {
      if (ws.hostNodeId === this.service.nodeId) {
        const repo = this.#hostedRepo(repoId)
        refs = await this.#refs(repo.barePath)
        if (!refs[`refs/heads/${branch}`]) throw new MeshError('remote_branch_not_found', `Hosted repository has no branch "${branch}".`)
        const fetched = await git(ws.path, ['fetch', repo.barePath, '+refs/heads/*:refs/remotes/lanmesh/*'], { timeoutMs: this.config.pushTimeoutMs })
        if (fetched.code !== 0) fail(fetched, 'git_pull_failed', 'Could not fetch branches from the hosted repository.')
      } else {
        const peer = this.resolvePeer(ws.hostNodeId)
        const localRefs = await git(ws.path, ['for-each-ref', '--format=%(objectname)', 'refs/heads', 'refs/remotes/lanmesh', 'refs/tags'])
        const haves = [...new Set(localRefs.stdout.split(/\r?\n/).map((item) => item.trim()).filter((item) => SHA40.test(item)))]
        const bundle = await this.rpcToPeer(peer, 'git.bundle', {
          repoId, wants: [`refs/heads/${branch}`], haves,
        }, { timeoutMs: this.config.pushTimeoutMs })
        refs = bundle.refs ?? {}
        const remoteSha = refs[`refs/heads/${branch}`]
        if (!remoteSha) throw new MeshError('remote_branch_not_found', `${peer.name} has no branch "${branch}" in ${repoId}.`)
        if (bundle.empty) {
          const exists = await git(ws.path, ['cat-file', '-e', `${remoteSha}^{commit}`])
          if (exists.code === 0) await git(ws.path, ['update-ref', `refs/remotes/lanmesh/${branch}`, remoteSha])
        } else {
          if (typeof bundle.bundleBase64 !== 'string') throw new MeshError('git_bundle_empty', 'Peer returned an invalid Git bundle.')
          const bundleFile = path.join(tempDir, 'pull.bundle')
          fs.writeFileSync(bundleFile, Buffer.from(bundle.bundleBase64, 'base64'))
          const fetched = await git(ws.path, ['fetch', bundleFile, '+refs/heads/*:refs/remotes/lanmesh/*'], { timeoutMs: this.config.pushTimeoutMs })
          if (fetched.code !== 0) fail(fetched, 'git_pull_failed', 'Could not import Git objects from the peer bundle.')
        }
      }
      const remoteRef = `refs/remotes/lanmesh/${branch}`
      const remoteSha = refs[`refs/heads/${branch}`]
      const head = (await git(ws.path, ['rev-parse', '--verify', 'HEAD'])).stdout.trim()
      const currentNow = await this.#currentBranch(ws.path)
      const base = { repoId, branch, remoteRef, head, remoteSha, currentBranch: currentNow, hostNodeId: ws.hostNodeId, hostName: ws.hostName }
      if (branch !== currentNow) {
        return { ...base, status: 'fetched', message: `Fetched "${branch}" to ${remoteRef}. Check it out or merge it with local Git commands.` }
      }
      if (head === remoteSha) return { ...base, status: 'up-to-date' }
      const dirty = await this.#isDirty(ws.path)
      const ffPossible = await git(ws.path, ['merge-base', '--is-ancestor', head, remoteSha])
      if (ffPossible.code === 0) {
        if (dirty) {
          return { ...base, status: 'fetched', canFastForward: true, worktreeDirty: true, message: 'Remote commits were fetched, but the working tree has uncommitted changes. Commit or stash them, then run git_pull again or merge the remote-tracking ref locally.' }
        }
        const merged = await git(ws.path, ['merge', '--ff-only', remoteSha], { timeoutMs: this.config.pushTimeoutMs })
        if (merged.code !== 0) fail(merged, 'git_merge_failed', 'Fast-forward merge failed. Inspect the local working tree.')
        const newHead = (await git(ws.path, ['rev-parse', 'HEAD'])).stdout.trim()
        return { ...base, status: 'pulled', previousHead: head, head: newHead }
      }
      const ahead = await git(ws.path, ['merge-base', '--is-ancestor', remoteSha, head])
      if (ahead.code === 0) {
        return { ...base, status: 'ahead', message: 'Local branch has commits that are not on the hosted repo yet. Run git_push.' }
      }
      return { ...base, status: 'diverged', message: `Local "${branch}" and hosted "${branch}" have diverged. ${remoteRef} was fetched; merge or rebase locally, resolve conflicts, commit, then git_push. No local files were overwritten.` }
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true })
    }
  }

  async rpcRepos() {
    const repos = Object.values(this.data.gitRepos)
      .filter((repo) => repo.hostNodeId === this.service.nodeId)
      .map((repo) => ({ repoId: repo.repoId, name: repo.name, branch: repo.branch, updatedAt: repo.updatedAt }))
    return { repos }
  }

  async rpcRepoInfo(params) {
    const repo = this.#hostedRepo(params?.repoId)
    const refs = await this.#refs(repo.barePath)
    return {
      repoId: repo.repoId,
      name: repo.name,
      hostNodeId: repo.hostNodeId,
      hostName: repo.hostName,
      branch: repo.branch,
      refs,
      updatedAt: repo.updatedAt,
    }
  }

  async rpcBundle(params) {
    const repo = this.#hostedRepo(params?.repoId)
    const refs = await this.#refs(repo.barePath)
    let bundleArgs
    if (params.all === true) {
      bundleArgs = ['--all']
    } else {
      const wants = Array.isArray(params.wants) ? params.wants.slice(0, 50).map(cleanRelativeBranchRef) : []
      if (wants.length === 0) throw new MeshError('git_ref_required', 'A bundle needs a branch/tag ref or all=true.')
      for (const want of wants) {
        const exists = await git(repo.barePath, ['rev-parse', '--verify', want])
        if (exists.code !== 0) throw new MeshError('remote_branch_not_found', `Hosted repository has no ref ${want}.`)
      }
      const haves = []
      for (const sha of [...new Set(Array.isArray(params.haves) ? params.haves : [])].slice(0, 256)) {
        if (typeof sha !== 'string' || !SHA40.test(sha)) continue
        const exists = await git(repo.barePath, ['cat-file', '-e', `${sha}^{commit}`])
        if (exists.code === 0) haves.push(`^${sha}`)
      }
      bundleArgs = [...wants, ...haves]
    }
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-lanmesh-git-bundle-'))
    try {
      const file = path.join(tempDir, 'repo.bundle')
      const created = await git(repo.barePath, ['bundle', 'create', file, ...bundleArgs], { timeoutMs: this.config.pushTimeoutMs })
      if (created.code !== 0) {
        if (/Refusing to create empty bundle/i.test(`${created.stderr}\n${created.stdout}`)) return { empty: true, refs }
        fail(created, 'git_bundle_failed', 'Could not create the Git bundle on the hosting node.')
      }
      const bytes = fs.readFileSync(file)
      if (bytes.length > this.config.maxArchiveBytes) {
        throw new MeshError('git_bundle_too_large', `Git bundle is ${bytes.length} bytes, above the ${this.config.maxArchiveBytes} byte limit. Increase maxArchiveBytes in plugin config or push smaller branch increments.`)
      }
      return { empty: false, size: bytes.length, bundleBase64: bytes.toString('base64'), refs }
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true })
    }
  }

  async rpcPushBundle(params) {
    const repo = this.#hostedRepo(params?.repoId)
    const branch = cleanBranch(params.branch)
    if (typeof params.bundleBase64 !== 'string' || params.bundleBase64.length === 0) throw new MeshError('invalid_git_bundle', 'bundleBase64 is required.')
    if (params.bundleBase64.length > Math.ceil(this.config.maxArchiveBytes * 1.4) + 1024) throw new MeshError('git_bundle_too_large', 'Incoming Git bundle exceeds the configured maxArchiveBytes.')
    const bytes = Buffer.from(params.bundleBase64, 'base64')
    if (bytes.length === 0 || bytes.length > this.config.maxArchiveBytes) throw new MeshError('git_bundle_too_large', 'Incoming Git bundle is empty or too large.')
    const beforeRes = await git(repo.barePath, ['rev-parse', '--verify', `refs/heads/${branch}`])
    const previousTip = beforeRes.code === 0 ? beforeRes.stdout.trim() : null
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'dsh-lanmesh-git-receive-'))
    try {
      const file = path.join(tempDir, 'push.bundle')
      fs.writeFileSync(file, bytes)
      const fetched = await git(repo.barePath, ['fetch', file, `refs/heads/${branch}:refs/heads/${branch}`], { timeoutMs: this.config.pushTimeoutMs })
      if (fetched.code !== 0) {
        const combined = `${fetched.stderr}\n${fetched.stdout}`
        const nonFf = /non-fast-forward|fetch first|rejected|updates? were rejected/i.test(combined)
        fail(fetched, nonFf ? 'non_fast_forward' : 'git_push_failed', nonFf ? `Push of "${branch}" was rejected because it is not a fast-forward update. Pull and merge first.` : 'Could not apply the Git bundle to the hosted repository.')
      }
      const tip = (await git(repo.barePath, ['rev-parse', `refs/heads/${branch}`])).stdout.trim()
      this.service.store.update((state) => {
        const current = state.gitRepos?.[repo.repoId]
        if (current) current.updatedAt = this.service.now()
      })
      return { status: 'pushed', repoId: repo.repoId, branch, tip, previousTip }
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true })
    }
  }
}
