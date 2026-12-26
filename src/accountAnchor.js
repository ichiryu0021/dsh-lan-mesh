import { createHash, timingSafeEqual } from 'node:crypto'

/**
 * Domain separation for the account anchor. The anchor is a one-way digest of
 * the signed-in DeepSeek account id, so a node can prove it knows that id
 * without ever broadcasting the id itself.
 */
export const ACCOUNT_ANCHOR_DOMAIN = 'dsh-lan-mesh/account-anchor/v1'

/** Derive the stable, non-reversible account fingerprint from an account id. */
export function accountAnchorFor(userId) {
  if (typeof userId !== 'string' || userId.length === 0 || userId.length > 512) return null
  return createHash('sha256')
    .update(`${ACCOUNT_ANCHOR_DOMAIN}|${userId}`)
    .digest()
    .subarray(0, 16)
    .toString('base64url')
}

/** Compare two anchors without leaking their length through timing. */
export function anchorsMatch(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || !a || !b) return false
  const left = Buffer.from(a, 'base64url')
  const right = Buffer.from(b, 'base64url')
  if (left.length !== right.length || left.length === 0) return false
  return timingSafeEqual(left, right)
}

/** Short human-readable form shown in the pairing panel. */
export function anchorLabel(anchor) {
  if (typeof anchor !== 'string' || !anchor) return null
  return anchor.replace(/[^A-Za-z0-9]/g, '').slice(0, 8).toUpperCase()
}

/**
 * Read the signed-in DeepSeek account id through the Host account service.
 * `getDeviceIdentity` answers from local state; it only carries a user id once
 * a profile read has succeeded, so this falls back to one profile request.
 * Every failure degrades to `{ status }` — pairing keeps working manually.
 */
export async function readAccountAnchor(ctx, client = {}) {
  const account = ctx?.get?.('deepseekAccount') ?? ctx?.deepseekAccount ?? null
  if (!account) return { status: 'unavailable', userId: null, anchor: null }
  let userId = null
  let deviceId = null
  try {
    const identity = await account.getDeviceIdentity?.()
    userId = typeof identity?.userId === 'string' ? identity.userId : null
    deviceId = typeof identity?.deviceId === 'string' ? identity.deviceId : null
  } catch (error) {
    return { status: 'error', userId: null, anchor: null, error: error instanceof Error ? error.message : String(error) }
  }
  if (!userId && account.getProfile) {
    try {
      const metadata = {
        version: client.version ?? '0.0.0',
        locale: client.locale ?? 'en_US',
        timezoneOffsetSeconds: Number.isFinite(client.timezoneOffsetSeconds)
          ? client.timezoneOffsetSeconds
          : -new Date().getTimezoneOffset() * 60,
      }
      const profile = await account.getProfile(metadata)
      if (profile?.status === 'ready' && typeof profile.value?.id === 'string') userId = profile.value.id
    } catch (error) {
      return {
        status: 'error',
        userId: null,
        anchor: null,
        ...(deviceId ? { deviceId } : {}),
        error: error instanceof Error ? error.message : String(error),
      }
    }
  }
  const anchor = accountAnchorFor(userId)
  if (!anchor) return { status: 'signed-out', userId: null, anchor: null, ...(deviceId ? { deviceId } : {}) }
  return { status: 'ready', userId, anchor, ...(deviceId ? { deviceId } : {}) }
}
