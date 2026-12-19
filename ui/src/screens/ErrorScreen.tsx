import { useState } from 'react';

import { PlainHeader } from '../components/Chrome';
import { Cross, Download, ShieldAlert, Warning } from '../components/Icons';
import { useI18n } from '../i18n';
import type { ErrorKind } from '../types';

/** Our own releases page: never a link from the backend (untrusted, D5). */
export const RELEASES_URL = 'https://github.com/Armatura-Create/spectra/releases';

const DANGER: ErrorKind[] = ['consent_mismatch', 'certificate'];

/**
 * Errors before or outside the scan. The elevated client opens no browser:
 * the releases link is shown and can be copied.
 */
export function ErrorScreen({
  kind,
  detail,
  version,
  sessionActive,
  onRetry,
  onClose,
  onEnd,
}: {
  kind: ErrorKind;
  detail: string | null;
  version: string;
  sessionActive: boolean;
  onRetry: () => void;
  onClose: () => void;
  onEnd: () => void;
}) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  const danger = DANGER.includes(kind);
  const icon =
    kind === 'incompatible' ? (
      <Download size={28} color="#79C0FF" />
    ) : danger ? (
      <ShieldAlert size={28} color="#FF8A8F" />
    ) : kind === 'network' || kind === 'upload_failed' ? (
      <Warning size={28} color="#F2C14E" />
    ) : (
      <Cross size={28} color="#A3AEBB" />
    );

  async function copy() {
    try {
      await navigator.clipboard.writeText(RELEASES_URL);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }

  const card = (
    <section className={danger ? 'card error-card error-danger' : 'card error-card'} aria-labelledby="error-title">
      {icon}
      <h1 id="error-title">{t(`error.${kind}.title`)}</h1>
      <p>{t(`error.${kind}.text`)}</p>
      {kind === 'consent_mismatch' && <p>{t('error.consent_mismatch.hint')}</p>}
      {kind === 'incompatible' && (
        <>
          <span className="mono wrap-any" style={{ fontSize: 14 }}>{RELEASES_URL}</span>
          <span className="faint" style={{ fontSize: 13 }}>{t('error.version', { version })}</span>
        </>
      )}
      {detail && kind !== 'session_unavailable' && <span className="detail">{detail}</span>}
      <div className="actions">
        {kind === 'network' && !sessionActive && (
          <button type="button" className="btn btn-primary btn-small" onClick={onRetry}>
            {t('error.network.retry')}
          </button>
        )}
        {kind === 'incompatible' && (
          <button type="button" className="btn btn-primary btn-small" onClick={copy}>
            {copied ? t('error.incompatible.copied') : t('error.incompatible.copy')}
          </button>
        )}
        {sessionActive ? (
          <button type="button" className="btn-end" onClick={onEnd}>
            {t('top.end')}
          </button>
        ) : (
          <button type="button" className="btn btn-quiet btn-small" onClick={onClose}>
            {t('error.close')}
          </button>
        )}
      </div>
    </section>
  );

  if (sessionActive) {
    // The session still runs (an upload failed): shown inside the session layout.
    return <main className="session-main">{card}</main>;
  }
  return (
    <div className="app">
      <PlainHeader version={version} />
      <main className="center-page">{card}</main>
    </div>
  );
}
