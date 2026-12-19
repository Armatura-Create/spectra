// Mirror of crates/spectra-app/src/model.rs (serde, snake_case). The UI only
// renders this snapshot; it never sees keys, tokens or backend URLs (DESIGN §4).

export type Stage =
  | 'preparation'
  | 'processes'
  | 'game'
  | 'kernel'
  | 'history'
  | 'devices'
  | 'probes'
  | 'analysis'
  | 'upload'
  | 'awaiting_admin';

export interface Run {
  text: string;
  odd: boolean;
}

export interface DomainDisplay {
  ascii: string;
  unicode: string | null;
  mixed_scripts: boolean;
  runs: Run[];
}

export interface ConsentView {
  community: string;
  admin: string;
  code: string;
  live_media: boolean;
  recording: boolean;
  chat: boolean;
  probe_count: number;
  window_days: number;
  media_host: string | null;
  max_minutes: number;
}

export type StageState = 'pending' | 'running' | 'done';

export interface ScanView {
  stages: { stage: Stage; state: StageState }[];
  percent: number;
  check: string | null;
}

export type EndedReason =
  | 'admin'
  | 'expired'
  | 'player_stopped'
  | 'connection_lost'
  | 'declined'
  | 'other';

export type ErrorKind =
  | 'session_unavailable'
  | 'incompatible'
  | 'network'
  | 'certificate'
  | 'backend_invalid'
  | 'consent_mismatch'
  | 'upload_failed'
  | 'unexpected';

export type ChatKind = 'admin' | 'player' | 'admin_joined' | 'admin_left';

export interface ChatLine {
  kind: ChatKind;
  text: string;
  at: string;
}

export type Phase =
  | { phase: 'resolving' }
  | { phase: 'entry'; clipboard_link: string | null; invalid: boolean }
  | { phase: 'consent'; session: ConsentView }
  | { phase: 'claiming' }
  | { phase: 'scanning'; scan: ScanView }
  | { phase: 'sent' }
  | { phase: 'ended'; reason: EndedReason; report_sent: boolean; closing_in: number }
  | { phase: 'error'; error: ErrorKind; detail: string | null; session_active: boolean };

export type Model = Phase & {
  version: string;
  domain: DomainDisplay | null;
  admin: { name: string; present: boolean } | null;
  chat_enabled: boolean;
  chat: ChatLine[];
  expires_in: number | null;
  expiring: boolean;
};

/** A probe the backend asked for (spec/schemas/ruleset.schema.json). */
export interface ProbeDef {
  id: string;
  kind: 'file' | 'registry_key' | 'registry_value';
  path: string;
  value_name?: string;
  collect: ('exists' | 'metadata' | 'sha256' | 'signature' | 'value')[];
}

/** "What was sent": the report as uploaded, without assessments (D10). */
export interface SentView {
  // The report's shape is spec/schemas/report.schema.json; read defensively.
  report: Record<string, unknown>;
  probes: ProbeDef[];
}
