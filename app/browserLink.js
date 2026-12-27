// Lets the Anti-Linkem browser extension ask this app about a clicked link.
// Listens on 127.0.0.1 only, so nothing outside this PC can reach it, and answers
// only our own extension: browsers always state who is asking (the Origin header)
// and websites can't fake it.
//
//   /hello  the extension is there
//   /check  { link }       -> { status: 'waiting', id, stage } or a final answer
//   /wait   { id, stage }  -> the same; held until something changes
//
// Every answer also has the app's version, so the extension knows when it was updated.
// Final answers: { status: 'open', url } and { status: 'closed' }.

import { createServer } from 'node:http';

export const PORT = 47615; // also in extension/background.js and extension/manifest.json
// Set by "key" in extension/manifest.json. A copy from the Chrome Web Store gets its own id: add it here.
export const EXTENSION_IDS = new Set(['dkhkiipgdbpbdlofdngbfjgdcmoiljmo']);

const HOLD_MS = 15_000; // shorter than the 30 s after which Chrome gives up on a request
const GONE_MS = 5_000; // no new /wait for this long: the page was closed
const MAX_OPEN = 50;
const MAX_BODY = 20_000;

/**
 * One link the extension is waiting on. The app moves it through stages
 * ('checking', then a decide() result) and ends it with open() or close().
 */
class Question {
  #answer = null;
  #waiter = null;
  #lastAsked = Date.now();
  stage = 'checking';

  constructor(id) {
    this.id = id;
  }

  setStage(stage) {
    this.stage = stage;
    this.#wake();
  }

  /** Let the browser open the link. Returns false when nobody is waiting for the answer any more. */
  open(url) {
    return this.#finish({ status: 'open', url });
  }

  close() {
    return this.#finish({ status: 'closed' });
  }

  get listening() {
    return !this.#answer && (Boolean(this.#waiter) || Date.now() - this.#lastAsked < GONE_MS);
  }

  #finish(answer) {
    if (!this.listening) return false;
    this.#answer = answer;
    this.#wake();
    return true;
  }

  #wake() {
    this.#waiter?.();
  }

  /** What to tell the extension, once it differs from the stage it already knows. */
  async next(knownStage, holdMs) {
    this.#waiter?.(); // only the newest request waits
    if (!this.#answer && this.stage === knownStage) {
      await new Promise((resolve) => {
        const timer = setTimeout(done, holdMs);
        const self = this;
        function done() {
          clearTimeout(timer);
          if (self.#waiter === done) self.#waiter = null;
          resolve();
        }
        this.#waiter = done;
      });
    }
    this.#lastAsked = Date.now();
    return this.#answer ?? { status: 'waiting', id: this.id, stage: this.stage };
  }

  get finished() {
    return Boolean(this.#answer) || !this.listening;
  }
}

async function readBody(request) {
  let text = '';
  for await (const chunk of request) {
    text += chunk;
    if (text.length > MAX_BODY) throw new Error('too long');
  }
  return JSON.parse(text || '{}');
}

/**
 * @param {{ onLink: (link: string, question: Question) => void, onSeen?: () => void, onError?: (error: Error) => void, version?: string, port?: number, holdMs?: number }} options
 */
export function startBrowserLink({ onLink, onSeen = () => {}, onError = () => {}, version, port = PORT, holdMs = HOLD_MS }) {
  const questions = new Map();
  let nextId = 1;

  async function answer(path, body) {
    if (path === '/hello') return { status: 'ok' };
    if (path === '/check') {
      if (typeof body.link !== 'string' || !/^https?:\/\//i.test(body.link)) return null;
      for (const [id, question] of questions) if (question.finished) questions.delete(id);
      if (questions.size >= MAX_OPEN) return null;
      const question = new Question(String(nextId++));
      questions.set(question.id, question);
      onLink(body.link, question);
      return { status: 'waiting', id: question.id, stage: 'checking' };
    }
    if (path === '/wait') {
      const question = questions.get(String(body.id));
      return question ? question.next(body.stage, holdMs) : { status: 'closed' };
    }
    return null;
  }

  const server = createServer(async (request, response) => {
    const send = (code, body) => response.writeHead(code, { 'content-type': 'application/json', 'cache-control': 'no-store' }).end(JSON.stringify(body));
    const id = /^chrome-extension:\/\/([a-p]{32})$/.exec(request.headers.origin ?? '')?.[1];
    if (request.method !== 'POST' || !EXTENSION_IDS.has(id)) return send(403, { error: 'not allowed' });
    try {
      const body = await readBody(request);
      onSeen();
      const result = await answer(request.url, body);
      if (result) send(200, { ...result, version });
      else send(400, { error: 'bad request' });
    } catch {
      send(400, { error: 'bad request' });
    }
  });
  server.on('error', onError);
  server.listen(port, '127.0.0.1');
  return server;
}
