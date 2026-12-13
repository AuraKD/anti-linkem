// Hard time limits for online checks. A slow or stuck service must never hold
// up a verdict, so each check gives up after a few seconds and the app carries
// on with what it already knows.

/**
 * Resolve with the promise's value, or with fallback() if it takes longer than ms
 * or fails. Never rejects.
 * @template T
 * @param {Promise<T>} promise
 * @param {number} ms
 * @param {(reason: 'timeout'|Error) => T} fallback
 * @returns {Promise<T>}
 */
export function withTimeout(promise, ms, fallback) {
  let timer;
  const limit = new Promise((resolve) => {
    timer = setTimeout(() => resolve(fallback('timeout')), ms);
  });
  const work = Promise.resolve(promise).then(
    (value) => value,
    (error) => fallback(error instanceof Error ? error : new Error(String(error))),
  );
  return Promise.race([work, limit]).finally(() => clearTimeout(timer));
}

/** An AbortSignal that fires after ms, built from setTimeout so it works everywhere. */
export function timeoutSignal(ms) {
  const controller = new AbortController();
  setTimeout(() => controller.abort(Object.assign(new Error('timed out'), { name: 'TimeoutError' })), ms);
  return controller.signal;
}
