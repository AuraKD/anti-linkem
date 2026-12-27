// Keeps the installed app up to date from our GitHub releases.
//
// A new version is downloaded in the background and checked against the SHA-512
// that the release lists (latest.yml). Then the user picks when to restart; if
// they never do, it is installed the next time they quit Anti-Linkem.
//
// electron-updater does the downloading and installing. It is passed in, so the
// tests can run without Electron.

const FIRST_CHECK_MS = 10_000; // let the app start, and any clicked link through, first
const CHECK_EVERY_MS = 6 * 60 * 60 * 1000;

/**
 * @typedef {{ status: 'off'|'store'|'idle'|'checking'|'current'|'downloading'|'ready'|'error', version?: string, percent?: number }} UpdateState
 * @param {{ updater: object|null, onChange?: (state: UpdateState) => void, onReady?: (version: string) => void, log?: (message: string) => void, fromStore?: boolean }} options
 *   updater: electron-updater's autoUpdater, or null when this copy can't update itself (run from source)
 *   fromStore: the Microsoft Store keeps this copy up to date (updater is null then)
 */
export function startUpdates({ updater, onChange = () => {}, onReady = () => {}, log = () => {}, fromStore = false }) {
  let state = { status: updater ? 'idle' : fromStore ? 'store' : 'off' };
  let checking = false;

  function set(next) {
    if (next.status === state.status && next.version === state.version && next.percent === state.percent) return;
    state = next;
    onChange(state);
  }

  async function check() {
    if (!updater || checking || state.status === 'downloading') return;
    checking = true;
    // An update that is ready stays on offer while we look for an even newer one.
    if (state.status !== 'ready') set({ status: 'checking' });
    try {
      const result = await updater.checkForUpdates();
      result?.downloadPromise?.catch(() => {}); // reported by the 'error' event
    } catch {
      // reported by the 'error' event
    } finally {
      checking = false;
      if (state.status === 'checking') set({ status: 'error' });
    }
  }

  function install() {
    if (state.status !== 'ready') return;
    log(`installing update ${state.version}`);
    updater.quitAndInstall(true, true); // no installer screens; start again afterwards
  }

  if (updater) {
    updater.autoDownload = true;
    updater.autoInstallOnAppQuit = true;
    updater.disableWebInstaller = true;
    updater.logger = { info: (m) => log(`update: ${m}`), warn: (m) => log(`update: ${m}`), error: (m) => log(`update failed: ${m?.message ?? m}`) };

    updater.on('update-not-available', () => state.status !== 'ready' && set({ status: 'current' }));
    updater.on('update-available', ({ version }) => {
      if (state.status !== 'ready' || state.version !== version) set({ status: 'downloading', version, percent: 0 });
    });
    updater.on('download-progress', ({ percent }) => {
      if (state.status === 'downloading') set({ ...state, percent: Math.floor(percent) });
    });
    updater.on('update-downloaded', ({ version }) => {
      if (state.status === 'ready' && state.version === version) return; // the same one, found again
      set({ status: 'ready', version });
      onReady(version);
    });
    updater.on('error', () => state.status !== 'ready' && set({ status: 'error' }));

    setTimeout(check, FIRST_CHECK_MS).unref();
    setInterval(check, CHECK_EVERY_MS).unref();
  }

  return {
    get state() {
      return state;
    },
    check,
    install,
  };
}
