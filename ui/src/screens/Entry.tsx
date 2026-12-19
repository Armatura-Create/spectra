import { useState, type FormEvent } from 'react';

import { PlainHeader } from '../components/Chrome';
import { Clipboard, Shield, Spinner } from '../components/Icons';
import { useI18n } from '../i18n';

function Footer() {
  const { t } = useI18n();
  return (
    <footer className="footer">
      <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
        <Shield size={16} color="#A3AEBB" />
        {t('footer.no_collection')}
      </span>
      <span>{t('footer.source')}</span>
    </footer>
  );
}

/** FR-01 fallback: no session in the file name, the player pastes a link. */
export function Entry({
  version,
  clipboardLink,
  invalid,
  onSubmit,
}: {
  version: string;
  clipboardLink: string | null;
  invalid: boolean;
  onSubmit: (link: string) => void;
}) {
  const { t } = useI18n();
  const [link, setLink] = useState('');

  function submit(event: FormEvent) {
    event.preventDefault();
    if (link.trim()) onSubmit(link.trim());
  }

  return (
    <div className="app">
      <PlainHeader version={version} />
      <main className="center-page">
        <form className="column" onSubmit={submit}>
          <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
            <span className="eyebrow">{t('entry.eyebrow')}</span>
            <h1 className="h1" style={{ fontSize: 30 }}>{t('entry.title')}</h1>
            <p className="lead">
              {t('entry.lead_before')}
              <span className="mono" style={{ fontSize: 13, color: 'var(--text)' }}>{t('entry.lead_name')}</span>
              {t('entry.lead_after')}
            </p>
          </div>

          {clipboardLink && (
            <section className="clip" aria-label={t('entry.clipboard_title')}>
              <Clipboard size={22} color="#79C0FF" />
              <div className="clip-text">
                <span style={{ fontSize: 14, fontWeight: 600 }}>{t('entry.clipboard_title')}</span>
                <span className="mono wrap-any muted" style={{ fontSize: 13 }}>{clipboardLink}</span>
              </div>
              <button type="button" className="btn btn-outline-accent" onClick={() => onSubmit(clipboardLink)}>
                {t('entry.clipboard_use')}
              </button>
            </section>
          )}

          <div className="field">
            <label htmlFor="link">{t('entry.label')}</label>
            <input
              id="link"
              className="input"
              type="url"
              inputMode="url"
              autoComplete="off"
              spellCheck={false}
              placeholder="https://…/check?spectra_session=…"
              value={link}
              aria-invalid={invalid}
              aria-describedby="link-hint"
              onChange={(e) => setLink(e.target.value)}
            />
            {invalid && <span className="field-error" role="alert">{t('entry.invalid')}</span>}
            <span id="link-hint" className="faint" style={{ fontSize: 13, lineHeight: 1.5 }}>{t('entry.hint')}</span>
          </div>

          <button type="submit" className="btn btn-primary" style={{ alignSelf: 'flex-start' }} disabled={!link.trim()}>
            {t('entry.continue')}
          </button>
        </form>
      </main>
      <Footer />
    </div>
  );
}

/** Contacting the backend (resolve or claim). */
export function Waiting({ version, title, address }: { version: string; title: string; address: string | null }) {
  const { t } = useI18n();
  return (
    <div className="app">
      <PlainHeader version={version} />
      <main className="center-page">
        <div className="column" style={{ alignItems: 'center', textAlign: 'center' }} role="status">
          <Spinner size={32} color="#58A6FF" />
          <h1 className="h1">{title}</h1>
          {address && <span className="mono wrap-any" style={{ fontSize: 18 }}>{address}</span>}
          <p className="lead">{t('resolving.lead')}</p>
        </div>
      </main>
      <Footer />
    </div>
  );
}
