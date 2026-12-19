import type { ReactNode } from 'react';

import type { LiveMedia, LiveState } from '../media/engine';
import { litBars, SPEAKING, useLevel } from '../media/waveform';
import { useI18n } from '../i18n';
import type { Admin, MediaView } from '../types';
import { Chat, Mic, MicOff, Monitor, MonitorOff, Person, Speaker, SpeakerOff } from './Icons';

export function initials(name: string): string {
  const letters = name
    .split(/\s+/)
    .filter(Boolean)
    .slice(0, 2)
    .map((word) => [...word][0] ?? '')
    .join('');
  return letters.toUpperCase() || '?';
}

/** Five bars that follow a level; static heights with reduced motion are fine. */
export function LevelBars({
  level,
  bars = 5,
  height = 14,
  color,
}: {
  level: number;
  bars?: number;
  height?: number;
  color: string;
}) {
  const lit = litBars(level, bars);
  return (
    <span className="level" aria-hidden="true" style={{ height }}>
      {Array.from({ length: bars }, (_, i) => (
        <span
          key={i}
          style={{
            height: Math.round(height * (0.35 + (0.65 * (i + 1)) / bars)),
            background: i < lit ? color : 'var(--border)',
          }}
        />
      ))}
    </span>
  );
}

function Avatar({ admin, speaking }: { admin: Admin; speaking: boolean }) {
  const ring = speaking ? ' avatar-speaking' : '';
  return admin.avatar ? (
    <img className={`avatar avatar-lg${ring}`} src={admin.avatar} alt="" />
  ) : (
    <span className={`avatar avatar-lg${ring}`} aria-hidden="true">
      {initials(admin.name)}
    </span>
  );
}

/**
 * The always-visible state of the call (owner's wish for P8): who is talking,
 * the player's microphone and the admin's voice, which monitor is shown.
 */
export function CallPanel({
  admin,
  media,
  live,
}: {
  admin: Admin;
  media: MediaView;
  live: { engine: LiveMedia; state: LiveState };
}) {
  const { t } = useI18n();
  const { engine, state } = live;
  const adminLevel = useLevel(state.listening === 'connected' ? engine.adminLevel : null);
  const micLevel = useLevel(state.mic === 'on' ? engine.micLevel : null);
  const speaking = admin.present && adminLevel > SPEAKING;

  let mic: { icon: ReactNode; label: string; className: string; title?: string };
  if (state.mode === 'chat') {
    mic = { icon: <Chat size={18} />, label: t('live.chat_only'), className: 'call-btn', title: t('live.chat_only_hint') };
  } else if (state.mic === 'unavailable') {
    mic = { icon: <MicOff size={18} />, label: t('live.mic_none'), className: 'call-btn call-btn-warn' };
  } else if (state.mic === 'muted') {
    mic = { icon: <MicOff size={18} />, label: t('live.mic_muted'), className: 'call-btn call-btn-warn' };
  } else {
    mic = { icon: <Mic size={18} color="var(--ok-icon)" />, label: t('live.mic'), className: 'call-btn' };
  }

  const screen = state.sharing ? (
    <div className="screen-state screen-on">
      <Monitor size={18} />
      {media.streamed !== null
        ? t('live.screen_shown', { index: media.streamed + 1, count: media.displays })
        : t('live.screen_shown_any')}
    </div>
  ) : (
    <div className="screen-state screen-off">
      <MonitorOff size={18} />
      {state.setupDone ? t('live.screen_none') : t('live.screen_none_yet')}
    </div>
  );

  return (
    <section className="call" aria-label={t('live.panel')}>
      {admin.present ? (
        <div className="call-who">
          <Avatar admin={admin} speaking={speaking} />
          <div className="chat-who">
            <strong>{admin.name}</strong>
            <span className="faint" style={{ fontSize: 12 }}>{t('chat.admin_role')}</span>
          </div>
          <span className="call-voice" role="status">
            {speaking && <LevelBars level={adminLevel} height={22} color="var(--accent-strong)" />}
            <span className={speaking ? 'call-speaking' : 'presence-on'}>
              {speaking ? t('live.speaking') : t('live.on_call')}
            </span>
          </span>
        </div>
      ) : (
        <div className="call-who">
          <span className="avatar avatar-lg avatar-empty" aria-hidden="true">
            <Person size={22} color="var(--placeholder)" />
          </span>
          <div className="chat-who">
            <strong>{t('live.admin_waiting')}</strong>
            <span className="faint" style={{ fontSize: 12, lineHeight: 1.4 }}>{t('live.admin_waiting_hint')}</span>
          </div>
        </div>
      )}
      <div className="call-controls">
        <button
          type="button"
          className={mic.className}
          aria-pressed={state.mode === 'voice' && state.mic === 'on'}
          title={mic.title}
          onClick={() => engine.toggleMic()}
        >
          {mic.icon}
          {mic.label}
          {state.mode === 'voice' && state.mic === 'on' && (
            <LevelBars level={micLevel} bars={4} color="var(--ok-icon)" />
          )}
        </button>
        <button
          type="button"
          className={state.adminVoice ? 'call-btn' : 'call-btn call-btn-warn'}
          aria-pressed={state.adminVoice}
          onClick={() => engine.toggleAdminVoice()}
        >
          {state.adminVoice ? <Speaker size={18} /> : <SpeakerOff size={18} />}
          {t('live.admin_voice')}
        </button>
      </div>
      {screen}
    </section>
  );
}
