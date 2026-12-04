/**
 * In-memory brute-force guard for the login form: after `maxFailures` failed attempts from
 * the same key (client IP) within `windowMs`, further attempts are refused until the window
 * expires. A successful login clears the key. Memory-only is fine for a single-node appliance;
 * a restart simply resets the counters.
 */
export class LoginThrottle {
  #entries = new Map<string, { count: number; resetAt: number }>()

  constructor(
    private maxFailures = 10,
    private windowMs = 15 * 60 * 1000,
    private now: () => number = Date.now
  ) {}

  /** Milliseconds until `key` may try again, or 0 when it is not blocked. */
  retryAfter(key: string): number {
    const entry = this.#entries.get(key)
    if (!entry) return 0
    const t = this.now()
    if (t >= entry.resetAt) {
      this.#entries.delete(key)
      return 0
    }
    return entry.count >= this.maxFailures ? entry.resetAt - t : 0
  }

  recordFailure(key: string): void {
    const t = this.now()
    const entry = this.#entries.get(key)
    if (!entry || t >= entry.resetAt) {
      this.#entries.set(key, { count: 1, resetAt: t + this.windowMs })
    } else {
      entry.count++
    }
    if (this.#entries.size > 10_000) this.#prune(t)
  }

  clear(key: string): void {
    this.#entries.delete(key)
  }

  #prune(t: number) {
    for (const [k, v] of this.#entries) if (t >= v.resetAt) this.#entries.delete(k)
  }
}

export const loginThrottle = new LoginThrottle()
