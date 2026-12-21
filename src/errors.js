/** Error with a stable machine-readable code and optional JSON details. */
export class MeshError extends Error {
  constructor(code, message, details) {
    super(message)
    this.name = 'MeshError'
    this.code = code
    if (details !== undefined) this.details = details
  }
}

/** Convert an unknown thrown value into a safe wire error. */
export function wireError(error) {
  if (error instanceof MeshError) {
    return {
      code: error.code,
      message: error.message,
      ...(error.details === undefined ? {} : { details: error.details }),
    }
  }
  return {
    code: 'internal_error',
    message: error instanceof Error ? error.message : String(error),
  }
}
