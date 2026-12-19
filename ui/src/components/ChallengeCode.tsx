import { useState } from 'react';

import { useI18n } from '../i18n';
import type { IdentityStatus } from '../types';
import { Check, Clock, Copy, Info } from './Icons';

/**
 * The in-game chat code (D20, mockup 8b). The code is untrusted text from the
 * server, shown as text; the result comes without detail (DESIGN §12.6).
 */
export function ChallengeCode({ code, identity }: { code: string; identity: IdentityStatus | null }) {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  return (
    <section className="card challenge" aria-labelledby="challenge-title">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <h2 id="challenge-title" className="challenge-title">{t('challenge.title')}</h2>
        <p className="lead" style={{ fontSize: 14 }}>{t('challenge.text')}</p>
      </div>
      <div className="challenge-row">
        <output className="challenge-code" aria-label={t('challenge.code')}>{code}</output>
        <button
          type="button"
          className="btn btn-quiet btn-small"
          onClick={() => {
            void navigator.clipboard
              ?.writeText(code)
              .then(() => setCopied(true))
              .catch(() => undefined);
          }}
        >
          <Copy size={18} />
          {copied ? t('challenge.copied') : t('challenge.copy')}
        </button>
      </div>
      {identity === null && (
        <p className="challenge-wait" role="status">
          <Clock size={16} color="var(--faint)" />
          {t('challenge.waiting')}
        </p>
      )}
      {identity === 'confirmed' && (
        <div className="identity identity-ok" role="status">
          <Check size={20} color="var(--ok-icon)" />
          <span>
            <strong>{t('identity.confirmed')}</strong>
            <span>{t('identity.confirmed_text')}</span>
          </span>
        </div>
      )}
      {identity !== null && identity !== 'confirmed' && (
        <div className="identity" role="status">
          <Info size={20} color="var(--faint)" />
          <span>
            <strong>{t('identity.other')}</strong>
            <span>{t('identity.other_text')}</span>
          </span>
        </div>
      )}
    </section>
  );
}
