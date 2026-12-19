// The UI's only way to the Rust side: Tauri IPC commands and two events. No
// network access from JS (DESIGN §4): the CSP allows `ipc:` only.

import type { MediaStatus, Model, SentView } from './types';

interface TauriGlobal {
  core: { invoke<T>(command: string, args?: Record<string, unknown>): Promise<T> };
  event: {
    listen<T>(event: string, handler: (event: { payload: T }) => void): Promise<() => void>;
  };
}

declare global {
  interface Window {
    __TAURI__?: TauriGlobal;
  }
}

export interface Backend {
  model(): Promise<Model>;
  onModel(handler: (model: Model) => void): Promise<() => void>;
  /** The window's close button during a session: confirm first (D29). */
  onConfirmEnd(handler: () => void): Promise<() => void>;
  submitLink(link: string): Promise<void>;
  consent(accept: boolean): Promise<void>;
  endCheck(): Promise<void>;
  sendChat(text: string): Promise<void>;
  sentView(): Promise<SentView | null>;
  close(): Promise<void>;
  retry(): Promise<void>;
  /** WHIP (`publish`) or WHEP (`listen`): the offer in, the answer out. Rust holds the token. */
  mediaNegotiate(kind: 'publish' | 'listen', sdp: string): Promise<string>;
  mediaStatus(status: MediaStatus): Promise<void>;
}

export function tauriBackend(tauri: TauriGlobal): Backend {
  const call = <T,>(command: string, args?: Record<string, unknown>) =>
    tauri.core.invoke<T>(command, args);
  return {
    model: () => call<Model>('model'),
    onModel: (handler) => tauri.event.listen<Model>('model', (e) => handler(e.payload)),
    onConfirmEnd: (handler) => tauri.event.listen<null>('confirm_end', () => handler()),
    submitLink: (link) => call('submit_link', { link }),
    consent: (accept) => call('consent', { accept }),
    endCheck: () => call('end_check'),
    sendChat: (text) => call('send_chat', { text }),
    sentView: () => call<SentView | null>('sent_view'),
    close: () => call('close'),
    retry: () => call('retry'),
    mediaNegotiate: (kind, sdp) => call<string>('media_negotiate', { kind, sdp }),
    mediaStatus: (status) => call('media_status', { status }),
  };
}
