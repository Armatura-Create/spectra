import { LOCALES, useI18n } from '../i18n';
import type { DomainDisplay } from '../types';
import { Clock, Logo } from './Icons';

/** `m:ss` in the last five minutes, otherwise whole minutes. */
export function formatLeft(seconds: number, locale: string): string {
  if (seconds <= 300) {
    const m = Math.floor(seconds / 60);
    const s = Math.floor(seconds % 60);
    return `${m}:${String(s).padStart(2, '0')}`;
  }
  const minutes = Math.ceil(seconds / 60);
  return locale === 'ru' ? `${minutes} мин` : `${minutes} min`;
}

export function LanguageSwitch() {
  const { locale, setLocale, t } = useI18n();
  return (
    <div className="lang" role="group" aria-label={t('lang.label')}>
      {LOCALES.map((l) => (
        <button key={l} type="button" aria-pressed={locale === l} onClick={() => setLocale(l)}>
          {l.toUpperCase()}
        </button>
      ))}
    </div>
  );
}

/** Header before a session: brand, an optional right-hand note, language. */
export function PlainHeader({ version, note }: { version?: string; note?: string }) {
  const { t } = useI18n();
  return (
    <header className="header">
      <div className="brand">
        <Logo />
        <span className="brand-name">SPECTRA</span>
        {version && <span className="pill">{t('brand.version', { version })}</span>}
      </div>
      <span className="spacer" />
      {note && <span className="faint" style={{ fontSize: 13 }}>{note}</span>}
      <LanguageSwitch />
    </header>
  );
}

/** Header during a session: address, state, time left and "End check" (D29). */
export function SessionHeader({
  domain,
  sent,
  left,
  recording = false,
  onEnd,
}: {
  domain: DomainDisplay | null;
  sent: boolean;
  left: number | null;
  /** "● Recording" while the backend records the stream (DESIGN §7.4). */
  recording?: boolean;
  onEnd: () => void;
}) {
  const { t, locale } = useI18n();
  return (
    <header className="header">
      <Logo />
      {domain && <span className="domain-small wrap-any">{domain.unicode ?? domain.ascii}</span>}
      {sent ? (
        <span className="status status-sent">{t('top.sent')}</span>
      ) : (
        <span className="status status-running">
          <span className="dot" />
          {t('top.running')}
        </span>
      )}
      {recording && (
        <span className="status status-rec" role="status">
          <span className="dot" />
          {t('live.recording')}
        </span>
      )}
      <span className="spacer" />
      {left !== null && <span className="faint" style={{ fontSize: 13 }}>{t('top.left', { time: formatLeft(left, locale) })}</span>}
      <LanguageSwitch />
      <button type="button" className="btn-end" onClick={onEnd}>
        {t('top.end')}
      </button>
    </header>
  );
}

export function ExpiryBanner({ left }: { left: number }) {
  const { t, locale } = useI18n();
  return (
    <div className="banner-warn" role="status">
      <Clock size={18} />
      {t('top.expiring', { time: formatLeft(left, locale) })}
    </div>
  );
}
