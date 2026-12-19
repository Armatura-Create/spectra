import { useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';

import { useI18n } from '../i18n';
import type { ChatLine } from '../types';
import { initials } from './CallPanel';
import { Send } from './Icons';

function clock(at: string, locale: string): string {
  const date = new Date(at);
  return Number.isNaN(date.getTime())
    ? ''
    : date.toLocaleTimeString(locale, { hour: '2-digit', minute: '2-digit' });
}

/**
 * The admin and the text chat (D30). Admin messages are untrusted text from the
 * server: rendered as plain text by React, links are not links.
 */
export function ChatPanel({
  admin,
  chat,
  enabled,
  onSend,
  head,
}: {
  admin: { name: string; present: boolean } | null;
  chat: ChatLine[];
  enabled: boolean;
  onSend: (text: string) => Promise<void>;
  /** The call panel replaces the admin line when the session has live media. */
  head?: ReactNode;
}) {
  const { t, locale } = useI18n();
  const [draft, setDraft] = useState('');
  const [sending, setSending] = useState(false);
  const [failed, setFailed] = useState(false);
  const list = useRef<HTMLOListElement>(null);

  useEffect(() => {
    list.current?.lastElementChild?.scrollIntoView?.({ block: 'end' });
  }, [chat.length]);

  async function submit(event: FormEvent) {
    event.preventDefault();
    const text = draft.trim();
    if (!text || sending) return;
    setSending(true);
    setFailed(false);
    try {
      await onSend(text);
      setDraft('');
    } catch {
      setFailed(true);
    } finally {
      setSending(false);
    }
  }

  const name = admin?.name ?? '';
  return (
    <aside className="side" aria-label={t('chat.panel')}>
      {head}
      {!head && admin && (
        <div className="chat-head">
          <span className="avatar" aria-hidden="true">
            {initials(name)}
          </span>
          <div className="chat-who">
            <strong>{name}</strong>
            <span className="faint" style={{ fontSize: 12 }}>{t('chat.admin_role')}</span>
          </div>
          <span className={admin.present ? 'presence presence-on' : 'presence'}>
            {admin.present ? t('chat.present') : t('chat.absent')}
          </span>
        </div>
      )}
      <ol className="messages" ref={list} aria-live="polite" aria-label={t('chat.placeholder')}>
        {chat.length === 0 && <li className="msg-event">{enabled ? t('chat.empty') : t('chat.off')}</li>}
        {chat.map((line, i) => {
          const time = clock(line.at, locale);
          switch (line.kind) {
            case 'admin_joined':
              return <li key={i} className="msg-event">{t('chat.joined', { time })}</li>;
            case 'admin_left':
              return <li key={i} className="msg-event">{t('chat.left', { time })}</li>;
            case 'monitor_request':
              return (
                <li key={i} className="msg-event">
                  {line.text
                    ? t('chat.monitor_request', { time, index: line.text })
                    : t('chat.monitor_request_any', { time })}
                </li>
              );
            case 'challenge':
              return <li key={i} className="msg-event">{t('chat.challenge', { time })}</li>;
            case 'admin':
              return (
                <li key={i} className="msg msg-admin">
                  <span className="bubble">{line.text}</span>
                  <span className="msg-meta">{`${name} · ${time}`}</span>
                </li>
              );
            case 'player':
              return (
                <li key={i} className="msg msg-player">
                  <span className="bubble">{line.text}</span>
                  <span className="msg-meta">{`${t('chat.you')} · ${time}`}</span>
                </li>
              );
          }
        })}
      </ol>
      {enabled && (
        <form className="composer" onSubmit={submit}>
          <label htmlFor="chat-input" className="faint" style={{ fontSize: 12 }}>
            {t('chat.hint')}
          </label>
          <div className="composer-row">
            <input
              id="chat-input"
              className="input"
              placeholder={t('chat.placeholder')}
              maxLength={1000}
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
            <button type="submit" className="btn btn-primary icon-btn" aria-label={t('chat.send')} disabled={sending}>
              <Send size={18} color="#FFFFFF" />
            </button>
          </div>
          {failed && <span className="field-error" role="alert">{t('chat.failed')}</span>}
        </form>
      )}
    </aside>
  );
}
