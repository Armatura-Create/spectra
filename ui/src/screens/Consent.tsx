import { useEffect, useRef } from 'react';

import { PlainHeader } from '../components/Chrome';
import { DomainBlock } from '../components/Domain';
import { Chat, ListCheck, Mic, Monitor, RecordingDot, Search } from '../components/Icons';
import { PrivacyNote } from '../components/PrivacyNote';
import { useI18n } from '../i18n';
import type { ConsentView, DomainDisplay } from '../types';

/**
 * What the player agrees to (DESIGN §13.4): the address, who checks, what
 * happens, what is not collected, where the data goes (D46). Names from the
 * backend are marked as such.
 */
export function Consent({
  session,
  domain,
  onAnswer,
}: {
  session: ConsentView;
  domain: DomainDisplay;
  onAnswer: (accept: boolean) => void;
}) {
  const { t, tp } = useI18n();
  const suspicious = domain.mixed_scripts;
  const decline = useRef<HTMLButtonElement>(null);
  useEffect(() => {
    if (suspicious) decline.current?.focus();
  }, [suspicious]);

  return (
    <div className="app">
      <PlainHeader note={t('consent.step')} />
      <main className="page">
        <h1 className="h1">{t('consent.title')}</h1>

        <section className={suspicious ? 'card who who-warning' : 'card who'} aria-label={t('consent.address')}>
          <DomainBlock domain={domain} />
          <dl className="who-meta">
            <dt>{t('consent.community')}</dt>
            <dd>
              <strong>{session.community}</strong>
              <span className="tag">{t('consent.server_reported')}</span>
            </dd>
            <dt>{t('consent.admin')}</dt>
            <dd>
              <strong>{session.admin}</strong>
              <span className="tag">{t('consent.server_reported')}</span>
            </dd>
          </dl>
        </section>

        <div className="cols">
          <section className="card col-main" aria-labelledby="what">
            <h2 id="what" className="h2" style={{ padding: '16px 20px 8px' }}>{t('consent.what')}</h2>
            <ul className="items">
              {session.live_media && (
                <>
                  <li className="item">
                    <Monitor color="#79C0FF" />
                    <div className="item-body">
                      <strong>{t('consent.screen_title')}</strong>
                      <span>{t('consent.screen_text')}</span>
                    </div>
                  </li>
                  <li className="item">
                    <Mic color="#79C0FF" />
                    <div className="item-body">
                      <strong>{t('consent.voice_title')}</strong>
                      <span>{t('consent.voice_text')}</span>
                    </div>
                  </li>
                </>
              )}
              {session.recording && (
                <li className="item item-rec">
                  <RecordingDot />
                  <div className="item-body">
                    <strong>{t('consent.recording_title')}</strong>
                    <span>{t('consent.recording_text')}</span>
                  </div>
                </li>
              )}
              <li className="item">
                <Search color="#79C0FF" />
                <div className="item-body">
                  <strong>{t('consent.scan_title')}</strong>
                  <span>{tp('consent.scan_text', session.window_days)}</span>
                </div>
              </li>
              {session.probe_count > 0 && (
                <li className="item">
                  <ListCheck color="#79C0FF" />
                  <div className="item-body">
                    <strong>{tp('consent.probes_title', session.probe_count)}</strong>
                    <span>{t('consent.probes_text')}</span>
                  </div>
                </li>
              )}
              {session.chat && (
                <li className="item">
                  <Chat color="#79C0FF" />
                  <div className="item-body">
                    <strong>{t('consent.chat_title')}</strong>
                    <span>{t('consent.chat_text')}</span>
                  </div>
                </li>
              )}
            </ul>
          </section>

          <div className="col-side">
            <section className="card card-pad" aria-labelledby="not" style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
              <h2 id="not" className="h2">{t('consent.not')}</h2>
              <ul className="bullets">
                <li>{t('consent.not_files')}</li>
                <li>{t('consent.not_passwords')}</li>
                <li>{t('consent.not_memory')}</li>
                <li>{t('consent.not_screens')}</li>
                <li>{t('consent.not_names')}</li>
              </ul>
            </section>
            <PrivacyNote />
            <section className="card card-pad" aria-label={t('consent.details')}>
              <dl className="dl">
                {session.media_host && (
                  <>
                    <dt>{t('consent.media')}</dt>
                    <dd className="mono">{session.media_host}</dd>
                  </>
                )}
                <dt>{t('consent.duration')}</dt>
                <dd>{tp('consent.duration_value', session.max_minutes)}</dd>
                <dt>{t('consent.history')}</dt>
                <dd>{tp('consent.history_value', session.window_days)}</dd>
                <dt>{t('consent.code')}</dt>
                <dd className="mono">{session.code}</dd>
              </dl>
            </section>
          </div>
        </div>
      </main>

      <footer className="footer-actions">
        <span className="text">{suspicious ? t('consent.footer_mixed') : t('consent.footer')}</span>
        {suspicious ? (
          <div className="actions">
            <button type="button" ref={decline} className="btn btn-primary" onClick={() => onAnswer(false)}>
              {t('consent.decline')}
            </button>
            <button type="button" className="btn btn-secondary" onClick={() => onAnswer(true)}>
              {t('consent.accept_anyway')}
            </button>
          </div>
        ) : (
          <div className="actions">
            <button type="button" className="btn btn-secondary" onClick={() => onAnswer(false)}>
              {t('consent.decline')}
            </button>
            <button type="button" className="btn btn-primary" onClick={() => onAnswer(true)}>
              {t('consent.accept')}
            </button>
          </div>
        )}
      </footer>
    </div>
  );
}
