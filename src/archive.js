import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'
import { execFileSync } from 'node:child_process'
import { MeshError } from './errors.js'
import { sha256Hex } from './crypto.js'

export const BUNDLE_FORMAT = 'dsh-lan-mesh-bundle'
export const BUNDLE_VERSION = 1
export const DEFAULT_MAX_FILE_BYTES = 8 * 1024 * 1024
export const DEFAULT_MAX_ARCHIVE_BYTES = 48 * 1024 * 1024
export const DEFAULT_MAX_UNCOMPRESSED_BYTES = 192 * 1024 * 1024
export const DEFAULT_MAX_FILES = 20000

const EXCLUDED_DIRS = new Set([
  '.git',
  '.hg',
  '.svn',
  'node_modules',
  '.venv',
  'venv',
  '.tox',
  '__pycache__',
  '.mypy_cache',
  '.pytest_cache',
  '.cache',
  '.ssh',
  '.aws',
  '.gnupg',
  '.lan-mesh',
])
const EXCLUDED_NAMES = new Set(['.DS_Store', 'Thumbs.db'])
const SENSITIVE_NAMES = new Set([
  '.env',
  '.npmrc',
  '.pypirc',
  '.netrc',
  'credentials.json',
  'secrets.json',
  'id_rsa',
  'id_ecdsa',
  'id_ed25519',
])
const SENSITIVE_EXTENSIONS = new Set(['.pem', '.key', '.p12', '.pfx', '.jks', '.keystore', '.kdbx'])
const SAFE_ENV_SUFFIXES = ['.example', '.sample', '.template', '.dist']

function toPosix(relativePath) {
  return relativePath.split(path.sep).join('/')
}

/** Validate a bundle-relative POSIX path and reject traversal, absolute
 * paths, drive letters, empty segments, and control characters. */
export function cleanRelativePath(value) {
  if (typeof value !== 'string') throw new MeshError('invalid_path', 'A file path must be a string.')
  let rel = value.replaceAll('\\', '/')
  while (rel.startsWith('./')) rel = rel.slice(2)
  if (!rel || rel.startsWith('/') || rel.includes('\0') || /^[A-Za-z]:/.test(rel)) {
    throw new MeshError('invalid_path', `Unsafe bundle path: ${JSON.stringify(value)}`)
  }
  const parts = rel.split('/')
  if (parts.some((part) => part === '' || part === '.' || part === '..')) {
    throw new MeshError('invalid_path', `Unsafe bundle path: ${JSON.stringify(value)}`)
  }
  if (parts.some((part) => /[\x00-\x1f]/.test(part))) {
    throw new MeshError('invalid_path', 'Bundle path contains control characters.')
  }
  return parts.join('/')
}

/** Resolve a validated relative path below root and verify containment. */
export function safeResolve(root, relativePath) {
  const rel = cleanRelativePath(relativePath)
  const base = path.resolve(root)
  const resolved = path.resolve(base, ...rel.split('/'))
  const fromBase = path.relative(base, resolved)
  if (!fromBase || fromBase.startsWith('..') || path.isAbsolute(fromBase)) {
    throw new MeshError('invalid_path', `Path escapes its workspace: ${relativePath}`)
  }
  return resolved
}

/** Whether any existing component of a relative path below root is a
 * symlink. New components are allowed; an existing symlink is never
 * followed while applying a snapshot. */
export function hasSymlinkComponent(root, relativePath) {
  const rel = cleanRelativePath(relativePath)
  let current = path.resolve(root)
  for (const part of rel.split('/')) {
    current = path.join(current, part)
    let stat
    try {
      stat = fs.lstatSync(current)
    } catch (error) {
      if (error?.code === 'ENOENT') return false
      return true
    }
    if (stat.isSymbolicLink()) return true
  }
  return false
}

export function isSensitivePath(relativePath) {
  const parts = relativePath.split('/')
  const base = (parts.at(-1) ?? '').toLowerCase()
  if (base === '.env') return true
  if (base.startsWith('.env.') && !SAFE_ENV_SUFFIXES.some((suffix) => base.endsWith(suffix))) return true
  if (SENSITIVE_NAMES.has(base)) return true
  return SENSITIVE_EXTENSIONS.has(path.extname(base))
}

function globToRegExp(glob) {
  let pattern = glob.replaceAll('\\', '/').replace(/^\.\//, '').replace(/^\/+/, '').replace(/\/+$/, '')
  let out = ''
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i]
    if (ch === '*') {
      if (pattern[i + 1] === '*') {
        i += 1
        if (pattern[i + 1] === '/') {
          i += 1
          out += '(?:.*/)?'
        } else {
          out += '.*'
        }
      } else {
        out += '[^/]*'
      }
    } else if (ch === '?') {
      out += '[^/]'
    } else {
      out += ch.replace(/[|\\{}()[\]^$+*.]/g, '\\$&')
    }
  }
  return new RegExp(`^${out}$`)
}

function compileExcludes(patterns) {
  return (Array.isArray(patterns) ? patterns : [])
    .map((value) => (typeof value === 'string' ? value.trim() : ''))
    .filter(Boolean)
    .slice(0, 100)
    .map((pattern) => {
      const normalized = pattern.replaceAll('\\', '/').replace(/^\.\//, '').replace(/^\/+/, '').replace(/\/+$/, '')
      return { hasSlash: normalized.includes('/'), regex: globToRegExp(pattern) }
    })
}

function isUserExcluded(rel, excludes) {
  for (const item of excludes) {
    if (item.regex.test(rel)) return true
    if (!item.hasSlash && rel.split('/').some((part) => item.regex.test(part))) return true
  }
  return false
}

function isExcludedPath(rel, excludes) {
  const parts = rel.split('/')
  if (parts.some((part) => EXCLUDED_DIRS.has(part) || EXCLUDED_NAMES.has(part))) return true
  if (isUserExcluded(rel, excludes)) return true
  return false
}

function shouldSkipCandidate(rel, excludes, honorSensitive) {
  if (isExcludedPath(rel, excludes)) return 'excluded'
  if (honorSensitive && isSensitivePath(rel)) return 'sensitive'
  return null
}

/** Return files listed by Git for this exact repository root, or null when
 * Git is unavailable or root is not its own repository top level. */
function gitCandidates(root) {
  try {
    const top = execFileSync('git', ['-C', root, 'rev-parse', '--show-toplevel'], {
      encoding: 'utf8',
      timeout: 10000,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore'],
    }).trim()
    const same = process.platform === 'win32'
      ? path.resolve(top).toLowerCase() === path.resolve(root).toLowerCase()
      : path.resolve(top) === path.resolve(root)
    if (!same) return null
    const listing = execFileSync('git', ['-C', root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard'], {
      encoding: 'utf8',
      timeout: 15000,
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 64 * 1024 * 1024,
    })
    return [...new Set(listing.split('\0').filter(Boolean).map((item) => item.replaceAll('\\', '/')))].sort()
  } catch {
    return null
  }
}

function walkCandidates(root) {
  const found = []
  const stack = ['']
  while (stack.length > 0) {
    const relDir = stack.pop()
    let entries
    try {
      entries = fs.readdirSync(relDir ? path.join(root, ...relDir.split('/')) : root, { withFileTypes: true })
    } catch {
      continue
    }
    entries.sort((a, b) => a.name.localeCompare(b.name))
    for (const entry of entries) {
      const rel = relDir ? `${relDir}/${entry.name}` : entry.name
      if (entry.isDirectory()) {
        if (!EXCLUDED_DIRS.has(entry.name)) stack.push(rel)
      } else if (entry.isFile()) {
        found.push(rel)
      }
    }
  }
  return found.sort()
}

/** Hash one regular file without following symlinks. */
export function hashFile(filePath) {
  let stat
  try {
    stat = fs.lstatSync(filePath)
  } catch {
    return null
  }
  if (!stat.isFile()) return null
  return sha256Hex(fs.readFileSync(filePath))
}

export function manifestToBaseline(manifest) {
  const baseline = {}
  for (const entry of manifest) baseline[entry.path] = entry.sha256
  return baseline
}

/**
 * Build a compressed, integrity-checked snapshot of a working tree.
 * Git projects use Git's tracked + untracked-not-ignored file set; other
 * directories use a complete walk minus dependency/cache directories.
 * Sensitive credential-looking files are excluded in both modes.
 */
export function buildBundle(root, options = {}) {
  const canonicalRoot = fs.realpathSync(root)
  const maxFileBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES
  const maxArchiveBytes = options.maxArchiveBytes ?? DEFAULT_MAX_ARCHIVE_BYTES
  const maxUncompressedBytes = options.maxUncompressedBytes ?? DEFAULT_MAX_UNCOMPRESSED_BYTES
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES
  const excludes = compileExcludes(options.exclude)
  const candidates = (options.useGit === false ? null : gitCandidates(canonicalRoot)) ?? walkCandidates(canonicalRoot)
  const manifest = []
  const chunks = []
  const skippedLarge = []
  const skippedUnreadable = []
  let omittedSensitive = 0
  let omittedSymlinks = 0
  let uncompressedBytes = 0

  for (const raw of candidates) {
    let rel
    try {
      rel = cleanRelativePath(raw)
    } catch {
      continue
    }
    const skip = shouldSkipCandidate(rel, excludes, true)
    if (skip === 'sensitive') {
      omittedSensitive += 1
      continue
    }
    if (skip) continue
    const absolute = safeResolve(canonicalRoot, rel)
    let stat
    try {
      stat = fs.lstatSync(absolute)
    } catch {
      continue
    }
    if (stat.isSymbolicLink()) {
      omittedSymlinks += 1
      continue
    }
    if (!stat.isFile()) continue
    if (stat.size > maxFileBytes) {
      skippedLarge.push({ path: rel, size: stat.size, reason: 'larger_than_max_file_bytes' })
      continue
    }
    if (manifest.length >= maxFiles) {
      throw new MeshError('too_many_files', `Project has more than ${maxFiles} eligible files. Add exclude patterns, or raise maxFiles in the plugin configuration.`)
    }
    let data
    try {
      data = fs.readFileSync(absolute)
    } catch {
      skippedUnreadable.push(rel)
      continue
    }
    if (data.length > maxFileBytes) {
      skippedLarge.push({ path: rel, size: data.length, reason: 'larger_than_max_file_bytes' })
      continue
    }
    if (uncompressedBytes + data.length > maxUncompressedBytes) {
      throw new MeshError('archive_too_large', `Project snapshot exceeds ${maxUncompressedBytes} uncompressed bytes. Add exclude patterns, or raise maxUncompressedBytes in the plugin configuration.`)
    }
    const mode = stat.mode & 0o777
    manifest.push({ path: rel, size: data.length, sha256: sha256Hex(data), mode })
    chunks.push(data)
    uncompressedBytes += data.length
  }

  const header = Buffer.from(JSON.stringify({ format: BUNDLE_FORMAT, version: BUNDLE_VERSION, entries: manifest }), 'utf8')
  const length = Buffer.alloc(4)
  length.writeUInt32BE(header.length, 0)
  const archive = zlib.gzipSync(Buffer.concat([length, header, ...chunks]), { level: 6 })
  if (archive.length > maxArchiveBytes) {
    throw new MeshError('archive_too_large', `Compressed project snapshot is ${archive.length} bytes, above the ${maxArchiveBytes} byte limit. Add exclude patterns, or raise maxArchiveBytes in the plugin configuration.`)
  }
  return {
    archive,
    manifest,
    skippedLarge,
    skippedUnreadable,
    stats: {
      fileCount: manifest.length,
      archiveBytes: archive.length,
      uncompressedBytes,
      omittedSensitive,
      omittedSymlinks,
      skippedLarge: skippedLarge.slice(0, 20),
      skippedLargeCount: skippedLarge.length,
      skippedUnreadableCount: skippedUnreadable.length,
    },
  }
}

/** Decode and integrity-check a bundle in memory. Nothing is written here. */
export function decodeBundle(archive, options = {}) {
  const maxUncompressedBytes = options.maxUncompressedBytes ?? DEFAULT_MAX_UNCOMPRESSED_BYTES
  const maxFiles = options.maxFiles ?? DEFAULT_MAX_FILES
  if (!Buffer.isBuffer(archive)) archive = Buffer.from(archive)
  let raw
  try {
    raw = zlib.gunzipSync(archive, { maxOutputLength: maxUncompressedBytes + 1024 * 1024 })
  } catch (error) {
    if (error?.code === 'ERR_BUFFER_TOO_LARGE' || /larger than|maxOutputLength/i.test(String(error?.message))) {
      throw new MeshError('archive_too_large', `Bundle expands beyond ${maxUncompressedBytes} bytes.`)
    }
    throw new MeshError('invalid_bundle', 'Project bundle is not valid gzip data.')
  }
  if (raw.length < 4) throw new MeshError('invalid_bundle', 'Project bundle is truncated.')
  const headerLength = raw.readUInt32BE(0)
  if (headerLength <= 0 || headerLength > 8 * 1024 * 1024 || 4 + headerLength > raw.length) {
    throw new MeshError('invalid_bundle', 'Project bundle header is invalid.')
  }
  let header
  try {
    header = JSON.parse(raw.subarray(4, 4 + headerLength).toString('utf8'))
  } catch {
    throw new MeshError('invalid_bundle', 'Project bundle header is not JSON.')
  }
  if (header?.format !== BUNDLE_FORMAT || header?.version !== BUNDLE_VERSION || !Array.isArray(header.entries)) {
    throw new MeshError('invalid_bundle', 'Project bundle format or version is unsupported.')
  }
  if (header.entries.length > maxFiles) {
    throw new MeshError('invalid_bundle', `Project bundle contains more than ${maxFiles} files.`)
  }
  const files = new Map()
  const manifest = []
  const seen = new Set()
  let offset = 4 + headerLength
  for (const entry of header.entries) {
    if (!entry || typeof entry !== 'object') throw new MeshError('invalid_bundle', 'Project bundle has an invalid entry.')
    const rel = cleanRelativePath(entry.path)
    if (seen.has(rel)) throw new MeshError('invalid_bundle', `Project bundle repeats ${rel}.`)
    seen.add(rel)
    if (!Number.isSafeInteger(entry.size) || entry.size < 0 || offset + entry.size > raw.length) {
      throw new MeshError('invalid_bundle', `Project bundle has an invalid size for ${rel}.`)
    }
    if (typeof entry.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(entry.sha256)) {
      throw new MeshError('invalid_bundle', `Project bundle has an invalid hash for ${rel}.`)
    }
    const data = Buffer.from(raw.subarray(offset, offset + entry.size))
    offset += entry.size
    if (sha256Hex(data) !== entry.sha256) {
      throw new MeshError('invalid_bundle', `Project bundle checksum failed for ${rel}.`)
    }
    const mode = Number.isInteger(entry.mode) && entry.mode >= 0 && entry.mode <= 0o777 ? entry.mode : 0o644
    files.set(rel, data)
    manifest.push({ path: rel, size: entry.size, sha256: entry.sha256, mode })
  }
  if (offset !== raw.length) throw new MeshError('invalid_bundle', 'Project bundle has trailing unresolved bytes.')
  return { manifest, files }
}
