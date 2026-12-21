import fs from 'node:fs'
import path from 'node:path'
import { randomBytes } from 'node:crypto'

/** Small durable JSON store. Mutations go through update() and are
 * synchronously persisted with an atomic rename. */
export class JsonStore {
  constructor(filePath, defaults) {
    this.filePath = filePath
    this.defaults = defaults
    this.data = null
    fs.mkdirSync(path.dirname(filePath), { recursive: true })
    let loaded
    try {
      loaded = JSON.parse(fs.readFileSync(filePath, 'utf8'))
    } catch (error) {
      if (error?.code === 'ENOENT') {
        this.data = structuredClone(defaults())
        this.save()
        return
      }
      const corruptPath = `${filePath}.corrupt-${Date.now()}`
      try {
        fs.renameSync(filePath, corruptPath)
      } catch {
        // Initialization below will expose a useful write failure if the
        // directory itself is unusable.
      }
      this.data = structuredClone(defaults())
      this.data.recoveryNote = `Unreadable state was moved to ${corruptPath}`
      this.save()
      return
    }
    const base = defaults()
    this.data = {
      ...base,
      ...(loaded && typeof loaded === 'object' ? loaded : {}),
      version: 1,
      node: {
        ...base.node,
        ...(loaded?.node && typeof loaded.node === 'object' ? loaded.node : {}),
      },
      peers: loaded?.peers && typeof loaded.peers === 'object' ? loaded.peers : {},
      manualUrls: Array.isArray(loaded?.manualUrls) ? loaded.manualUrls : [],
      tasks: loaded?.tasks && typeof loaded.tasks === 'object' ? loaded.tasks : {},
      projects: loaded?.projects && typeof loaded.projects === 'object' ? loaded.projects : {},
      jobs: loaded?.jobs && typeof loaded.jobs === 'object' ? loaded.jobs : {},
      blockedNodes: loaded?.blockedNodes && typeof loaded.blockedNodes === 'object' ? loaded.blockedNodes : {},
      gitRepos: loaded?.gitRepos && typeof loaded.gitRepos === 'object' ? loaded.gitRepos : {},
      gitWorkspaces: loaded?.gitWorkspaces && typeof loaded.gitWorkspaces === 'object' ? loaded.gitWorkspaces : {},
      pairedPeers: loaded?.pairedPeers && typeof loaded.pairedPeers === 'object' ? loaded.pairedPeers : {},
    }
  }

  get() {
    return this.data
  }

  update(mutator) {
    const result = mutator(this.data)
    this.save()
    return result
  }

  save() {
    const tempPath = `${this.filePath}.${process.pid}.${randomBytes(4).toString('hex')}.tmp`
    fs.writeFileSync(tempPath, `${JSON.stringify(this.data, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 })
    try {
      fs.renameSync(tempPath, this.filePath)
    } catch (error) {
      try {
        fs.unlinkSync(tempPath)
      } catch {}
      throw error
    }
  }
}
