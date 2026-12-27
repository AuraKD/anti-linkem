// The only bridge between the window and the main process. The window can ask
// for actions by name; it gets no direct access to Node.js or the file system.
const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('antiLinkem', {
  action: (name, payload) => ipcRenderer.invoke('action', name, payload),
  onState: (callback) => ipcRenderer.on('state', (_event, state) => callback(state)),
  onUpdate: (callback) => ipcRenderer.on('update', (_event, update) => callback(update)),
});
