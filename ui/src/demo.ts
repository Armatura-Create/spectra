// Sample models for `npm run dev` in a browser (no Tauri) and for the tests.
// Development only: main.tsx loads this module only when import.meta.env.DEV.

import type { Backend } from './ipc';
import type { ConsentView, DomainDisplay, MediaView, Model, ScanView, SentView, Stage } from './types';

const base: Omit<Model, 'phase'> = {
  version: '0.1.0',
  domain: null,
  admin: null,
  chat_enabled: false,
  chat: [],
  expires_in: null,
  expiring: false,
  media: null,
  recording: false,
  challenge: null,
  identity: null,
};

export const domains: Record<'ascii' | 'idn' | 'mixed', DomainDisplay> = {
  ascii: {
    ascii: 'checks.example-league.org',
    unicode: null,
    mixed_scripts: false,
    runs: [{ text: 'checks.example-league.org', odd: false }],
  },
  idn: {
    ascii: 'xn--80adjurfhd.xn----7sbitnb1c.xn--p1ai',
    unicode: 'проверка.лига-кс.рф',
    mixed_scripts: false,
    runs: [{ text: 'проверка.лига-кс.рф', odd: false }],
  },
  mixed: {
    ascii: 'checks.xn--example-lague-43k.org',
    unicode: 'checks.example-lеague.org',
    mixed_scripts: true,
    runs: [
      { text: 'checks.example-l', odd: false },
      { text: 'е', odd: true },
      { text: 'ague.org', odd: false },
    ],
  },
};

export const consentView: ConsentView = {
  community: 'Example League',
  admin: 'Admin Example',
  code: 'K7F2QX9A3M',
  live_media: true,
  recording: true,
  chat: true,
  probe_count: 12,
  window_days: 30,
  media_host: 'media.example-league.org',
  max_minutes: 60,
};

const STAGES: Stage[] = ['preparation', 'processes', 'game', 'kernel', 'history', 'devices', 'probes', 'analysis', 'upload'];

export function scanAt(stage: Stage, percent: number, check: string | null): ScanView {
  const at = STAGES.indexOf(stage);
  return {
    stages: STAGES.map((s, i) => ({ stage: s, state: i < at ? 'done' : i === at ? 'running' : 'pending' })),
    percent,
    check,
  };
}

const session = {
  domain: domains.ascii,
  admin: { name: 'Admin Example', present: true, avatar: null },
  chat_enabled: true,
  chat: [
    { kind: 'admin_joined' as const, text: '', at: '2026-12-19T15:41:00Z' },
    {
      kind: 'admin' as const,
      text: 'Привет! Голос у меня пропал, пишу сюда. Оставайся на связи, посмотрю отчёт.',
      at: '2026-12-19T15:42:00Z',
    },
    { kind: 'player' as const, text: 'Ок, жду', at: '2026-12-19T15:42:30Z' },
  ],
  expires_in: 3120,
};

export const media: MediaView = {
  ice_servers: [],
  displays: 2,
  streamed: 0,
  monitor_request: null,
};

const live = {
  ...session,
  media,
  recording: true,
  chat: [
    { kind: 'admin_joined' as const, text: '', at: '2026-12-19T15:48:00Z' },
    {
      kind: 'admin' as const,
      text: 'Слышу тебя хорошо. Открой, пожалуйста, папку с игрой.',
      at: '2026-12-19T15:49:00Z',
    },
  ],
};

export const samples: Record<string, Model> = {
  entry: {
    ...base,
    phase: 'entry',
    clipboard_link: 'https://checks.example-league.org/check?spectra_session=K7F2QX9A3M',
    invalid: false,
  },
  resolving: { ...base, phase: 'resolving', domain: domains.ascii },
  consent: { ...base, phase: 'consent', session: consentView, domain: domains.ascii },
  'consent-idn': { ...base, phase: 'consent', session: consentView, domain: domains.idn },
  'consent-mixed': { ...base, phase: 'consent', session: consentView, domain: domains.mixed },
  scanning: { ...base, ...session, phase: 'scanning', scan: scanAt('history', 56, 'history.eventlog') },
  sent: { ...base, ...session, phase: 'sent', expires_in: 292, expiring: true },
  // Live media (P8): the setup and the call panel run in the browser (Chrome
  // asks for the microphone and the screen); without a media server the
  // connections keep retrying.
  'live-setup': {
    ...base,
    ...live,
    admin: { name: 'Admin Example', present: false, avatar: null },
    chat: [],
    phase: 'scanning',
    scan: scanAt('game', 24, 'cs2.install'),
  },
  live: { ...base, ...live, phase: 'sent' },
  'live-switch': {
    ...base,
    ...live,
    phase: 'sent',
    media: { ...media, monitor_request: { seq: 1, target: 1 } },
    chat: [...live.chat, { kind: 'monitor_request' as const, text: '2', at: '2026-12-19T15:52:00Z' }],
  },
  'live-challenge': {
    ...base,
    ...live,
    phase: 'sent',
    challenge: 'K7F2QX',
    chat: [...live.chat, { kind: 'challenge' as const, text: '', at: '2026-12-19T15:55:00Z' }],
  },
  ended: { ...base, phase: 'ended', reason: 'admin', report_sent: true, closing_in: 5 },
  'error-session_unavailable': { ...base, phase: 'error', error: 'session_unavailable', detail: null, session_active: false },
  'error-incompatible': { ...base, phase: 'error', error: 'incompatible', detail: 'backend does not speak protocol 1.0', session_active: false },
  'error-network': { ...base, phase: 'error', error: 'network', detail: 'network error: connection refused', session_active: false },
  'error-consent_mismatch': { ...base, phase: 'error', error: 'consent_mismatch', detail: 'claim differs: ruleset hash', session_active: false },
};

export const sentView: SentView = {
  report: {
    checks: [
      { id: 'system.os', status: 'completed', limitations: [], errors: [] },
      { id: 'history.usn', status: 'completed', limitations: ['usn_journal_shorter_than_window'], errors: [] },
      { id: 'history.amcache', status: 'unavailable', limitations: ['amcache_locked_by_system'], errors: [] },
      { id: 'rules', status: 'completed', limitations: [], errors: [] },
    ],
    findings: [
      {
        title: 'Kernel driver in a user or temporary folder',
        explanation: 'A driver lives, or lived, in a temporary folder.',
        evidence: [{ ref: 'inventory.drivers[3]', summary: 'C:\\WINDOWS\\temp\\cpuz159\\cpuz159_x64.sys' }],
        severity: undefined,
      },
    ],
    environment: {
      os: { product: 'Windows 11 Pro', display_version: '24H2', build: 26100, ubr: 2605, boot_time: '2026-12-19T10:42:28Z' },
      elevation: { mode: 'same_account' },
      displays: { count: 2 },
    },
    identity_binding: { steam: { active_steamid64: '76561197960287930', known_accounts: [{ steamid64: '76561197960287930' }] } },
    inventory: {
      processes: [{ pid: 4242, name: 'cs2.exe', image: { path: 'D:\\Games\\steamapps\\common\\Counter-Strike Global Offensive\\game\\bin\\win64\\cs2.exe', signature: { status: 'valid' } } }],
      drivers: [],
      prefetch: [],
      bam: [],
      pca: [],
      eventlog: [],
      usn: [],
      devices: [],
      probes: [
        { probe_id: 'loader-dat', exists: false, file: null, registry: null, error: null },
        { probe_id: 'loader-reg', exists: false, file: null, registry: null, error: null },
        { probe_id: 'steam-exe', exists: true, file: { signature: { status: 'valid' } }, registry: null, error: null },
        { probe_id: 'device', exists: null, file: null, registry: null, error: 'device_name' },
      ],
    },
  },
  probes: [
    { id: 'loader-dat', kind: 'file', path: '%APPDATA%\\ExampleLoader\\loader.dat', collect: ['exists', 'sha256'] },
    { id: 'loader-reg', kind: 'registry_value', path: 'HKCU\\Software\\ExampleLoader', value_name: 'InstallPath', collect: ['exists', 'value'] },
    { id: 'steam-exe', kind: 'file', path: '%STEAM%\\steam.exe', collect: ['sha256', 'signature'] },
    { id: 'device', kind: 'file', path: 'C:\\Tools\\COM1', collect: ['exists'] },
  ],
};

/** A backend that shows `?screen=<sample>` and logs what the UI asks for. */
export function demoBackend(search: string): Backend {
  const screen = new URLSearchParams(search).get('screen') ?? 'consent';
  let model: Model = samples[screen] ?? samples.consent!;
  const listeners: ((m: Model) => void)[] = [];
  const set = (next: Model) => {
    model = next;
    listeners.forEach((l) => l(model));
  };
  const log = (what: string) => async () => console.info('[demo]', what);
  return {
    model: async () => model,
    onModel: async (handler) => {
      listeners.push(handler);
      return () => undefined;
    },
    onConfirmEnd: async () => () => undefined,
    submitLink: async () => set(samples.consent!),
    consent: async (accept) => set(accept ? samples.scanning! : { ...samples.ended!, reason: 'declined', report_sent: false } as Model),
    endCheck: async () => set({ ...samples.ended!, reason: 'player_stopped' } as Model),
    sendChat: log('send_chat'),
    sentView: async () => sentView,
    close: log('close'),
    retry: log('retry'),
    mediaNegotiate: async (kind) => {
      console.info('[demo] media_negotiate', kind);
      throw new Error('no media server in the demo');
    },
    mediaStatus: async (status) => console.info('[demo] media_status', status),
  };
}
