/** Allows a few failures per key, then locks that key for a while. In memory, which is enough for one process. */
export class FailureLimiter {
  #failures = new Map<string, { count: number; until: number }>();
  #max: number;
  #lockMs: number;
  #now: () => number;
  constructor(max: number, lockMs: number, now: () => number) {
    this.#max = max;
    this.#lockMs = lockMs;
    this.#now = now;
  }
  /** Seconds left on the lock, or 0 when attempts are allowed. */
  lockedFor(key: string): number {
    const entry = this.#failures.get(key);
    if (!entry) return 0;
    if (entry.until <= this.#now()) {
      this.#failures.delete(key);
      return 0;
    }
    return entry.count >= this.#max ? Math.ceil((entry.until - this.#now()) / 1000) : 0;
  }
  fail(key: string): void {
    const count = (this.#failures.get(key)?.count ?? 0) + 1;
    this.#failures.set(key, { count, until: this.#now() + this.#lockMs });
  }
  clear(key: string): void {
    this.#failures.delete(key);
  }
}
