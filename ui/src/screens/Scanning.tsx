import { Check, Circle, Info, Spinner } from '../components/Icons';
import { useI18n } from '../i18n';
import type { ScanView } from '../types';

/** Stages and progress, no findings (D10). */
export function Scanning({ scan }: { scan: ScanView }) {
  const { t } = useI18n();
  const running = scan.stages.findIndex((s) => s.state === 'running');
  const current = scan.stages[running];
  return (
    <main className="session-main">
      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        <h1 className="h1">{t('scan.title')}</h1>
        <p className="lead">{t('scan.lead')}</p>
      </div>

      <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
        <div className="progress-head">
          <span>
            {current &&
              t('scan.step', {
                index: running + 1,
                total: scan.stages.length,
                stage: t(`stage.${current.stage}`),
              })}
          </span>
          <span>{scan.percent}%</span>
        </div>
        <div
          className="bar"
          role="progressbar"
          aria-label={t('scan.progress')}
          aria-valuenow={scan.percent}
          aria-valuemin={0}
          aria-valuemax={100}
        >
          <div style={{ width: `${scan.percent}%` }} />
        </div>
      </div>

      <ol className="stages">
        {scan.stages.map(({ stage, state }) => (
          <li key={stage} className={`stage stage-${state}`} aria-current={state === 'running' ? 'step' : undefined}>
            {state === 'done' && <Check color="#3FB950" />}
            {state === 'running' && <Spinner color="#58A6FF" />}
            {state === 'pending' && <Circle color="#5B6573" />}
            <span>{t(`stage.${stage}`)}</span>
            {state === 'done' && <span className="stage-extra">{t('scan.done')}</span>}
            {state === 'running' && scan.check && (
              <span className="stage-extra">{`${t(`check.${scan.check}`)}…`}</span>
            )}
          </li>
        ))}
      </ol>

      <p className="card note">
        <Info size={18} color="#A3AEBB" />
        {t('scan.note')}
      </p>
    </main>
  );
}
