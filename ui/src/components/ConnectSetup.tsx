import type { LiveMedia, LiveState } from '../media/engine';
import { litBars, useLevel } from '../media/waveform';
import { useI18n } from '../i18n';
import { Chat, Mic, Monitor } from './Icons';

/** Twelve-bar meter for the microphone check. */
function MicMeter({ level }: { level: number }) {
  const { t } = useI18n();
  const lit = litBars(level, 12);
  return (
    <div
      className="meter"
      role="meter"
      aria-label={t('live.mic_level')}
      aria-valuenow={Math.round(level * 100)}
      aria-valuemin={0}
      aria-valuemax={100}
    >
      {Array.from({ length: 12 }, (_, i) => (
        <span key={i} className={i < lit ? 'on' : undefined} />
      ))}
    </div>
  );
}

/**
 * Step by step before the admin sees anything (owner's wish for P8, D42): how
 * the player talks, a microphone check that stays local, then the screen.
 */
export function ConnectSetup({
  live,
  displays,
}: {
  live: { engine: LiveMedia; state: LiveState };
  displays: number;
}) {
  const { t, tp } = useI18n();
  const { engine, state } = live;
  const level = useLevel(state.mic === 'on' ? engine.micLevel : null);
  return (
    <>
      <section className="card setup-step" aria-labelledby="step-talk">
        <h2 id="step-talk" className="step-title">
          <span className="step-num" aria-hidden="true">1</span>
          {t('live.setup.talk')}
        </h2>
        <div className="choices" role="radiogroup" aria-labelledby="step-talk">
          <label className={state.mode === 'voice' ? 'choice choice-on' : 'choice'}>
            <input type="radio" name="talk" checked={state.mode === 'voice'} onChange={() => void engine.setMode('voice')} />
            <span className="choice-body">
              <span className="choice-title">
                <Mic size={18} color="var(--accent)" />
                {t('live.voice')}
              </span>
              <span className="choice-text">{t('live.voice_text')}</span>
            </span>
          </label>
          <label className={state.mode === 'chat' ? 'choice choice-on' : 'choice'}>
            <input type="radio" name="talk" checked={state.mode === 'chat'} onChange={() => void engine.setMode('chat')} />
            <span className="choice-body">
              <span className="choice-title">
                <Chat size={18} color="var(--muted)" />
                {t('live.chat')}
              </span>
              <span className="choice-text">{t('live.chat_text')}</span>
            </span>
          </label>
        </div>
        {state.mode === 'voice' &&
          (state.mic === 'unavailable' ? (
            <div className="mic-problem" role="alert">
              <strong>{t('live.mic_off_title')}</strong>
              <span>{t('live.mic_off_text')}</span>
              <div className="actions">
                <button type="button" className="btn btn-quiet btn-small" onClick={() => engine.toggleMic()}>
                  {t('live.retry')}
                </button>
                <button type="button" className="btn btn-secondary btn-small" onClick={() => void engine.setMode('chat')}>
                  {t('live.chat')}
                </button>
              </div>
            </div>
          ) : (
            <>
              <div className="mic-row">
                <label htmlFor="mic">{t('live.mic_label')}</label>
                <select
                  id="mic"
                  className="select"
                  value={state.micDevice ?? ''}
                  onChange={(e) => void engine.selectMic(e.target.value)}
                >
                  {state.mics.length === 0 && <option value="">{t('live.mic_default', { index: 1 })}</option>}
                  {state.mics.map((m, i) => (
                    <option key={m.id} value={m.id}>
                      {m.label || t('live.mic_default', { index: i + 1 })}
                    </option>
                  ))}
                </select>
                <MicMeter level={level} />
              </div>
              <p className="hint">{t('live.mic_hint')}</p>
            </>
          ))}
      </section>

      <section className="card setup-step" aria-labelledby="step-screen">
        <h2 id="step-screen" className="step-title">
          <span className="step-num" aria-hidden="true">2</span>
          {t('live.setup.screen')}
        </h2>
        <p className="setup-text">{t('live.setup.screen_text')}</p>
        {state.notice === 'window' && (
          <p className="field-error" role="alert">
            {t('live.window_title')}. {t('live.window_text')}
          </p>
        )}
        {state.notice === 'cancelled' && <p className="hint">{t('live.cancelled_hint')}</p>}
        <div className="setup-actions">
          <button type="button" className="btn btn-primary" disabled={state.picking} onClick={() => void engine.shareScreen()}>
            <Monitor size={18} color="#FFFFFF" />
            {state.notice === 'window' ? t('live.choose_again') : t('live.share')}
          </button>
          {displays > 0 && <span className="faint" style={{ fontSize: 13 }}>{tp('live.monitors', displays)}</span>}
        </div>
      </section>
    </>
  );
}
