import fs from 'node:fs'
import path from 'node:path'
import { randomBytes } from 'node:crypto'
import { MeshError } from './errors.js'
import { hasSymlinkComponent, hashFile, safeResolve } from './archive.js'

export const CONFLICT_POLICIES = ['abort', 'overwrite', 'keep_local']

function writeAtomic(destination, data, mode) {
  fs.mkdirSync(path.dirname(destination), { recursive: true })
  const tempPath = path.join(
    path.dirname(destination),
    `.dshmesh-${process.pid}-${randomBytes(5).toString('hex')}.tmp`,
  )
  try {
    fs.writeFileSync(tempPath, data, { mode: mode ?? 0o644 })
    if (process.platform !== 'win32' && mode !== undefined) {
      try {
        fs.chmodSync(tempPath, mode)
      } catch {}
    }
    try {
      fs.renameSync(tempPath, destination)
    } catch (error) {
      // Windows can refuse to replace a file briefly held by another process.
      if (process.platform === 'win32' && fs.existsSync(destination) && fs.lstatSync(destination).isFile()) {
        fs.unlinkSync(destination)
        fs.renameSync(tempPath, destination)
      } else {
        throw error
      }
    }
  } catch (error) {
    try {
      fs.unlinkSync(tempPath)
    } catch {}
    throw error
  }
}

function backupConflict(backupDir, targetRoot, rel, destination) {
  if (!backupDir) return
  const target = path.join(backupDir, ...rel.split('/'))
  fs.mkdirSync(path.dirname(target), { recursive: true })
  fs.copyFileSync(destination, target)
}

function inspectTarget(root, rel) {
  if (hasSymlinkComponent(root, rel)) {
    return { exists: true, regular: false, hash: null, destination: null, symlink: true }
  }
  const destination = safeResolve(root, rel)
  let stat = null
  try {
    stat = fs.lstatSync(destination)
  } catch {}
  if (!stat) return { exists: false, regular: false, hash: null, destination }
  if (!stat.isFile()) return { exists: true, regular: false, hash: null, destination }
  return { exists: true, regular: true, hash: hashFile(destination), destination }
}

/**
 * Three-way reconcile an incoming snapshot against a workspace.
 *
 * baseline is the last reconciled hash map (path -> sha256). A local file
 * that differs from baseline is never silently overwritten: abort stops
 * before changes, keep_local skips that path, and overwrite backs it up
 * before replacing it. The returned newBaseline is null on abort so the
 * caller can leave its durable baseline untouched.
 */
export function applySnapshot(root, incoming, baseline = {}, options = {}) {
  const policy = options.onConflict ?? 'abort'
  if (!CONFLICT_POLICIES.includes(policy)) {
    throw new MeshError('invalid_conflict_policy', `onConflict must be one of: ${CONFLICT_POLICIES.join(', ')}.`)
  }
  const maxUncompressedBytes = options.maxUncompressedBytes ?? 192 * 1024 * 1024
  const files = incoming.files
  const manifest = incoming.manifest
  if (!(files instanceof Map) || !Array.isArray(manifest)) {
    throw new MeshError('invalid_bundle', 'Decoded bundle is missing its file map or manifest.')
  }
  const targetRoot = path.resolve(root)
  fs.mkdirSync(targetRoot, { recursive: true })
  const manifestPaths = new Set()
  const writes = []
  const deletes = []
  const conflicts = []
  const newBaseline = { ...baseline }
  let totalBytes = 0

  for (const entry of manifest) {
    const rel = entry.path
    manifestPaths.add(rel)
    const data = files.get(rel)
    if (!data || data.length !== entry.size) {
      throw new MeshError('invalid_bundle', `Decoded bundle is missing file data for ${rel}.`)
    }
    totalBytes += entry.size
    if (totalBytes > maxUncompressedBytes) {
      throw new MeshError('archive_too_large', `Incoming snapshot exceeds ${maxUncompressedBytes} uncompressed bytes.`)
    }
    const local = inspectTarget(targetRoot, rel)
    const previousHash = Object.hasOwn(baseline, rel) ? baseline[rel] : null
    if (!local.exists) {
      writes.push({ rel, data, mode: entry.mode, reason: 'added', entry })
      newBaseline[rel] = entry.sha256
    } else if (!local.regular) {
      conflicts.push({ path: rel, reason: 'not_a_regular_file' })
    } else if (local.hash === entry.sha256) {
      newBaseline[rel] = entry.sha256
    } else if (previousHash !== null && local.hash === previousHash) {
      writes.push({ rel, data, mode: entry.mode, reason: 'updated', entry })
      newBaseline[rel] = entry.sha256
    } else {
      conflicts.push({ path: rel, reason: previousHash === null ? 'local_file_exists' : 'modified_on_both_sides' })
    }
  }

  for (const rel of Object.keys(baseline)) {
    if (manifestPaths.has(rel)) continue
    // A pull can omit a tracked path because it was too large or unreadable
    // on the sender, not because it was deleted. Never interpret such an
    // omission as a deletion.
    if (options.retainAbsent instanceof Set && options.retainAbsent.has(rel)) continue
    const local = inspectTarget(targetRoot, rel)
    const previousHash = baseline[rel]
    if (!local.exists) {
      delete newBaseline[rel]
    } else if (!local.regular) {
      conflicts.push({ path: rel, reason: 'not_a_regular_file' })
    } else if (local.hash === previousHash) {
      deletes.push({ rel, destination: local.destination, reason: 'removed' })
      delete newBaseline[rel]
    } else {
      conflicts.push({ path: rel, reason: 'locally_modified_but_removed_remotely' })
    }
  }

  if (conflicts.length > 0 && policy === 'abort') {
    return {
      status: 'conflict',
      applied: [],
      removed: [],
      skipped: [],
      conflicts,
      newBaseline: null,
      backupDir: null,
      overwritten: [],
    }
  }

  const conflictPaths = new Set(conflicts.map((item) => item.path))
  const overwritten = []
  const skipped = []
  let backupDir = null

  if (policy === 'overwrite' && conflicts.length > 0 && options.backupParent) {
    const existingConflicts = conflicts.filter((item) => inspectTarget(targetRoot, item.path).regular)
    if (existingConflicts.length > 0) {
      backupDir = path.join(options.backupParent, `${Date.now()}-${randomBytes(3).toString('hex')}`)
      for (const conflict of existingConflicts) {
        const local = inspectTarget(targetRoot, conflict.path)
        backupConflict(backupDir, targetRoot, conflict.path, local.destination)
      }
    }
  }

  if (policy === 'keep_local') {
    for (const conflict of conflicts) {
      skipped.push({ ...conflict, resolution: 'kept_local' })
      // Keep the previous baseline for this path so a later reconciliation
      // still notices the unresolved divergence.
      if (Object.hasOwn(baseline, conflict.path)) newBaseline[conflict.path] = baseline[conflict.path]
      else delete newBaseline[conflict.path]
    }
  } else if (policy === 'overwrite') {
    for (const conflict of conflicts) {
      overwritten.push({ ...conflict, resolution: 'remote_overwrote_local' })
      if (manifestPaths.has(conflict.path)) {
        const entry = manifest.find((candidate) => candidate.path === conflict.path)
        const data = files.get(conflict.path)
        const local = inspectTarget(targetRoot, conflict.path)
        if (!local.regular && local.exists) {
          throw new MeshError('not_a_regular_file', `Cannot overwrite non-file path ${conflict.path}. Move it away first.`)
        }
        writes.push({ rel: conflict.path, data, mode: entry.mode, reason: 'overwrote_local', entry })
        newBaseline[conflict.path] = entry.sha256
      } else {
        const local = inspectTarget(targetRoot, conflict.path)
        if (local.regular) deletes.push({ rel: conflict.path, destination: local.destination, reason: 'overwrote_local_delete' })
        delete newBaseline[conflict.path]
      }
    }
  }

  // Conflict writes were appended after the safe writes; do not duplicate a
  // path that was already planned as a safe write.
  const dedupWrites = []
  const writePaths = new Set()
  for (const item of writes) {
    if (writePaths.has(item.rel)) continue
    writePaths.add(item.rel)
    dedupWrites.push(item)
  }
  const dedupDeletes = []
  const deletePaths = new Set()
  for (const item of deletes) {
    if (deletePaths.has(item.rel) || writePaths.has(item.rel)) continue
    deletePaths.add(item.rel)
    dedupDeletes.push(item)
  }

  const applied = []
  for (const item of dedupWrites) {
    if (hasSymlinkComponent(targetRoot, item.rel)) {
      throw new MeshError('invalid_path', `Refusing to write through a symlink at ${item.rel}.`)
    }
    const destination = safeResolve(targetRoot, item.rel)
    writeAtomic(destination, item.data, item.mode)
    applied.push({ path: item.rel, action: 'write' })
  }
  const removed = []
  for (const item of dedupDeletes) {
    if (hasSymlinkComponent(targetRoot, item.rel)) {
      throw new MeshError('invalid_path', `Refusing to delete through a symlink at ${item.rel}.`)
    }
    const destination = safeResolve(targetRoot, item.rel)
    try {
      const stat = fs.lstatSync(destination)
      if (stat.isFile()) fs.unlinkSync(destination)
      removed.push({ path: item.rel, action: 'delete' })
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error
      removed.push({ path: item.rel, action: 'delete' })
    }
  }

  const reconciledCount = applied.length + removed.length
  let status = 'applied'
  if (skipped.length > 0) status = reconciledCount > 0 ? 'partial' : 'conflict'
  return {
    status,
    applied,
    removed,
    skipped,
    conflicts: policy === 'overwrite' ? overwritten : conflicts,
    overwritten: overwritten.map((item) => item.path),
    newBaseline,
    backupDir,
  }
}
