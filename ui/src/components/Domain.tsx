import { useI18n } from '../i18n';
import type { DomainDisplay } from '../types';
import { Lock, Warning } from './Icons';

/**
 * The backend's address in large type (FR-02, D32): Unicode and punycode for an
 * internationalized domain; a red warning when a label mixes alphabets, with
 * the odd letters marked.
 */
export function DomainBlock({ domain }: { domain: DomainDisplay }) {
  const { t } = useI18n();
  const address = (
    <span className="domain-big" data-testid="domain">
      {domain.runs.map((run, i) =>
        run.odd ? (
          <mark key={i} className="odd">
            {run.text}
          </mark>
        ) : (
          <span key={i}>{run.text}</span>
        ),
      )}
    </span>
  );
  const punycode = domain.unicode && (
    <span className="punycode">
      {t('consent.punycode')}
      <span className="mono">{domain.ascii}</span>
    </span>
  );
  if (domain.mixed_scripts) {
    return (
      <div className="who-address">
        <div className="alert" role="alert">
          <Warning size={24} color="#FF8A8F" />
          <div>
            <strong>{t('consent.mixed_title')}</strong>
            <p>{t('consent.mixed_text')}</p>
          </div>
        </div>
        <span className="label" style={{ color: 'var(--danger-text)' }}>{t('consent.address')}</span>
        {address}
        {punycode}
        <span style={{ fontSize: 13, color: 'var(--danger-text)' }}>{t('consent.mixed_marked')}</span>
      </div>
    );
  }
  return (
    <div className="who-address">
      <span className="label">{t('consent.address')}</span>
      {address}
      {punycode}
      <span className="secure">
        <Lock size={16} color="#3FB950" />
        {domain.unicode ? t('consent.idn_ok') : t('consent.secure')}
      </span>
    </div>
  );
}
