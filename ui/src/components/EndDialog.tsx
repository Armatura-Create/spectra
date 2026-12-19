import { useEffect, useRef } from 'react';

import { useI18n } from '../i18n';

/**
 * "End the check?" (D29). The safe choice is the default: focus starts on
 * "Continue", Escape cancels.
 */
export function EndDialog({
  stage,
  sent,
  onConfirm,
  onCancel,
}: {
  /** Localized name of the current stage. */
  stage: string;
  sent: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const { t } = useI18n();
  const cancel = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    cancel.current?.focus();
    const onKey = (event: KeyboardEvent) => {
      if (event.key === 'Escape') onCancel();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onCancel]);

  return (
    <div className="overlay">
      <section className="dialog" role="dialog" aria-modal="true" aria-labelledby="end-title">
        <h2 id="end-title">{t('end.title')}</h2>
        <p className="lead">{sent ? t('end.after_upload') : t('end.before_upload', { stage })}</p>
        <p className="faint" style={{ fontSize: 14 }}>{t('end.consequences')}</p>
        <div className="actions">
          <button type="button" className="btn btn-danger" onClick={onConfirm}>
            {t('end.confirm')}
          </button>
          <button type="button" className="btn btn-primary" ref={cancel} onClick={onCancel}>
            {t('end.cancel')}
          </button>
        </div>
      </section>
    </div>
  );
}
