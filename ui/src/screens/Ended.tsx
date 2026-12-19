import { useEffect, useState } from 'react';

import { PlainHeader } from '../components/Chrome';
import { Check } from '../components/Icons';
import { useI18n } from '../i18n';
import type { EndedReason } from '../types';

/** The end screen: closes itself (DESIGN §8.2 step 7). */
export function Ended({
  reason,
  reportSent,
  closingIn,
  onClose,
}: {
  reason: EndedReason;
  reportSent: boolean;
  closingIn: number;
  onClose: () => void;
}) {
  const { t, tp } = useI18n();
  const [left, setLeft] = useState(closingIn);
  useEffect(() => {
    if (left <= 0) return;
    const timer = window.setTimeout(() => setLeft(left - 1), 1000);
    return () => window.clearTimeout(timer);
  }, [left]);

  return (
    <div className="app">
      <PlainHeader />
      <main className="center-page">
        <div className="column" style={{ maxWidth: 560, alignItems: 'center', textAlign: 'center', gap: 20 }}>
          <span className="done-icon" aria-hidden="true">
            <Check size={32} color="#56D364" />
          </span>
          <h1 className="h1" style={{ fontSize: 28 }}>{t('ended.title')}</h1>
          <p className="lead" style={{ fontSize: 16 }}>{t(`ended.${reason}`)}</p>
          <ul className="card checklist" style={{ textAlign: 'left' }}>
            {reason !== 'declined' && (
              <li>
                <Check size={18} color="#3FB950" />
                {reportSent ? t('ended.report_sent') : t('ended.report_not_sent')}
              </li>
            )}
            <li>
              <Check size={18} color="#3FB950" />
              {t('ended.temp')}
            </li>
            <li>
              <Check size={18} color="#3FB950" />
              {t('ended.nothing_left')}
            </li>
          </ul>
          <p className="faint" style={{ fontSize: 14 }} role="timer">
            {tp('ended.closing', Math.max(left, 0))}
          </p>
          <button type="button" className="btn btn-primary" onClick={onClose} autoFocus>
            {t('ended.close')}
          </button>
        </div>
      </main>
    </div>
  );
}
