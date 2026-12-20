import { useState } from 'react';

import { useI18n } from '../i18n';
import { Copy } from './Icons';

/** Our own privacy policy (D46): a fixed address, never one from the backend. */
export const PRIVACY_URL = 'https://github.com/Armatura-Create/spectra/blob/main/PRIVACY.md';

/**
 * The short privacy notice on the consent screen (D46, SignPath conditions): where
 * the data goes and who is responsible for it, before anything is sent. The
 * elevated window opens no browser and has no network: the full policy's
 * address is shown as text and can be copied.
 */
export function PrivacyNote() {
  const { t } = useI18n();
  const [copied, setCopied] = useState(false);
  return (
    <section className="card card-pad privacy" aria-labelledby="privacy-title">
      <h2 id="privacy-title" className="h2">{t('consent.privacy')}</h2>
      <p className="privacy-text">{t('consent.privacy_text')}</p>
      <p className="privacy-text">{t('consent.privacy_community')}</p>
      <div className="privacy-link">
        <span className="faint">{t('consent.privacy_full')}</span>
        <span className="mono wrap-any" data-testid="privacy-url">{PRIVACY_URL}</span>
      </div>
      <button
        type="button"
        className="btn btn-quiet btn-small privacy-copy"
        onClick={() => {
          void navigator.clipboard
            ?.writeText(PRIVACY_URL)
            .then(() => setCopied(true))
            .catch(() => setCopied(false));
        }}
      >
        <Copy size={18} />
        <span aria-live="polite">{copied ? t('consent.privacy_copied') : t('consent.privacy_copy')}</span>
      </button>
    </section>
  );
}
