import { useState } from 'react';

import type { LiveMedia, LiveState } from '../media/engine';
import { useI18n } from '../i18n';
import type { MediaView } from '../types';
import { MicOff, Monitor, MonitorOff, MonitorSwap, Spinner, Warning } from './Icons';

/**
 * Above the session's main area once the screen was shared (mockup 7a): the
 * problems the player can act on, and the admin's monitor request (8a).
 */
export function LiveBanners({
  live,
  media,
}: {
  live: { engine: LiveMedia; state: LiveState };
  media: MediaView;
}) {
  const { t } = useI18n();
  const { engine, state } = live;
  const [dismissed, setDismissed] = useState(0);
  const request = media.monitor_request;
  const share = () => void engine.shareScreen();

  if (!state.setupDone) return null;
  return (
    <>
      {request && request.seq > dismissed && state.sharing && (
        <section className="switch" role="alert" aria-labelledby="switch-title">
          <div className="switch-head">
            <MonitorSwap size={24} color="var(--accent)" />
            <div style={{ display: 'flex', flexDirection: 'column', gap: 4, minWidth: 0 }}>
              <h2 id="switch-title" className="switch-title">
                {request.target !== null
                  ? t('live.switch_title', { index: request.target + 1 })
                  : t('live.switch_title_any')}
              </h2>
              <p className="switch-text">
                {media.streamed !== null
                  ? t('live.switch_text', { index: media.streamed + 1, count: media.displays })
                  : t('live.switch_text_any')}
              </p>
            </div>
          </div>
          <ol className="switch-steps" aria-label={t('live.switch_steps')}>
            <li>
              <span className="step-num" aria-hidden="true">1</span>
              {t('live.switch_step1')}
            </li>
            <li>
              <span className="step-num" aria-hidden="true">2</span>
              {request.target !== null
                ? t('live.switch_step2', { index: request.target + 1 })
                : t('live.switch_step2_any')}
            </li>
            <li>
              <span className="step-num" aria-hidden="true">3</span>
              {t('live.switch_step3')}
            </li>
          </ol>
          <div className="actions">
            <button type="button" className="btn btn-primary btn-small" disabled={state.picking} onClick={share}>
              <Monitor size={18} color="#FFFFFF" />
              {t('live.switch_button')}
            </button>
            <button type="button" className="btn btn-secondary btn-small" onClick={() => setDismissed(request.seq)}>
              {t('live.hide')}
            </button>
          </div>
        </section>
      )}

      {state.notice === 'window' && (
        <div className="live-alert live-alert-warn" role="alert">
          <Warning size={20} />
          <div className="live-alert-body">
            <strong>{t('live.window_title')}</strong>
            <span>{t('live.window_text')}</span>
            <button type="button" className="btn btn-primary btn-small" disabled={state.picking} onClick={share}>
              {t('live.choose_again')}
            </button>
          </div>
        </div>
      )}

      {!state.sharing && !state.picking && state.notice !== 'window' && (
        <div className="live-alert live-alert-warn" role="alert">
          <MonitorOff size={20} />
          <div className="live-alert-body">
            <strong>{t('live.unseen_title')}</strong>
            <span>{t('live.unseen_text')}</span>
            <button type="button" className="btn btn-primary btn-small" onClick={share}>
              {t('live.share')}
            </button>
          </div>
        </div>
      )}

      {state.mode === 'voice' && state.mic === 'unavailable' && (
        <div className="live-alert" role="alert">
          <MicOff size={20} />
          <div className="live-alert-body">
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
        </div>
      )}

      {(state.publishing === 'retrying' || state.listening === 'retrying') && (
        <div className="live-alert live-alert-info" role="status">
          <Spinner size={20} />
          <div className="live-alert-body">
            <strong>{t('live.reconnecting')}</strong>
            <span>{t('live.reconnecting_text')}</span>
          </div>
        </div>
      )}
    </>
  );
}
