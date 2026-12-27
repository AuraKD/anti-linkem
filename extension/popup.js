const status = document.getElementById('status');
const enabled = document.getElementById('enabled');
let connected = false;

function draw() {
  status.className = connected && enabled.checked ? 'on' : 'off';
  if (!enabled.checked) status.textContent = 'Off. Links open without being checked.';
  else if (connected) status.textContent = 'Connected to the Anti-Linkem app.';
  else status.textContent = 'Anti-Linkem isn’t running. Start the app so links can be checked.';
}

chrome.storage.local.get({ enabled: true }).then(async (stored) => {
  enabled.checked = stored.enabled;
  connected = (await chrome.runtime.sendMessage({ type: 'hello' }))?.status === 'ok';
  draw();
});
enabled.addEventListener('change', () => {
  chrome.storage.local.set({ enabled: enabled.checked });
  draw();
});
