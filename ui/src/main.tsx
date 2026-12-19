import '@fontsource-variable/inter';
import '@fontsource/jetbrains-mono/400.css';
import '@fontsource/jetbrains-mono/600.css';
import './styles.css';

import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';

import { App } from './App';
import { I18nProvider, defaultLocale } from './i18n';
import { type Backend, tauriBackend } from './ipc';

async function backend(): Promise<Backend | null> {
  if (window.__TAURI__) return tauriBackend(window.__TAURI__);
  if (import.meta.env.DEV) {
    const { demoBackend } = await import('./demo');
    return demoBackend(window.location.search);
  }
  return null;
}

const root = document.getElementById('root');
const chosen = await backend();
if (root && chosen) {
  createRoot(root).render(
    <StrictMode>
      <I18nProvider initial={defaultLocale(navigator.language)}>
        <App backend={chosen} />
      </I18nProvider>
    </StrictMode>,
  );
}
