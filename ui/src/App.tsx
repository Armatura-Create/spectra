import { useCallback, useEffect, useState } from 'react';

import { ChatPanel } from './components/ChatPanel';
import { ExpiryBanner, SessionHeader } from './components/Chrome';
import { EndDialog } from './components/EndDialog';
import { useI18n } from './i18n';
import type { Backend } from './ipc';
import { Consent } from './screens/Consent';
import { Ended } from './screens/Ended';
import { Entry, Waiting } from './screens/Entry';
import { ErrorScreen } from './screens/ErrorScreen';
import { Scanning } from './screens/Scanning';
import { Sent } from './screens/Sent';
import type { Model } from './types';

/** Counts `expires_in` down between model updates. */
function useCountdown(seconds: number | null): number | null {
  const [left, setLeft] = useState(seconds);
  useEffect(() => {
    setLeft(seconds);
    if (seconds === null) return;
    const started = Date.now();
    const timer = window.setInterval(() => {
      setLeft(Math.max(0, seconds - Math.floor((Date.now() - started) / 1000)));
    }, 1000);
    return () => window.clearInterval(timer);
  }, [seconds]);
  return left;
}

export function App({ backend }: { backend: Backend }) {
  const { t } = useI18n();
  const [model, setModel] = useState<Model | null>(null);
  const [confirmEnd, setConfirmEnd] = useState(false);
  const left = useCountdown(model?.expires_in ?? null);

  useEffect(() => {
    let stop: (() => void)[] = [];
    let live = true;
    void backend.onModel((m) => live && setModel(m)).then((u) => stop.push(u));
    void backend.onConfirmEnd(() => live && setConfirmEnd(true)).then((u) => stop.push(u));
    void backend.model().then((m) => live && setModel((current) => current ?? m));
    return () => {
      live = false;
      stop.forEach((u) => u());
      stop = [];
    };
  }, [backend]);

  const askEnd = useCallback(() => setConfirmEnd(true), []);
  const cancelEnd = useCallback(() => setConfirmEnd(false), []);
  const loadSent = useCallback(() => backend.sentView(), [backend]);

  if (!model) return null;

  switch (model.phase) {
    case 'entry':
      return (
        <Entry
          version={model.version}
          clipboardLink={model.clipboard_link}
          invalid={model.invalid}
          onSubmit={(link) => void backend.submitLink(link)}
        />
      );
    case 'resolving':
    case 'claiming':
      return (
        <Waiting
          version={model.version}
          title={model.phase === 'resolving' ? t('resolving.title') : t('claiming.title')}
          address={model.domain ? (model.domain.unicode ?? model.domain.ascii) : null}
        />
      );
    case 'consent':
      return model.domain ? (
        <Consent session={model.session} domain={model.domain} onAnswer={(accept) => void backend.consent(accept)} />
      ) : null;
    case 'ended':
      return (
        <Ended
          reason={model.reason}
          reportSent={model.report_sent}
          closingIn={model.closing_in}
          onClose={() => void backend.close()}
        />
      );
    case 'error':
      if (!model.session_active) {
        return (
          <ErrorScreen
            kind={model.error}
            detail={model.detail}
            version={model.version}
            sessionActive={false}
            onRetry={() => void backend.retry()}
            onClose={() => void backend.close()}
            onEnd={askEnd}
          />
        );
      }
      break;
    case 'scanning':
    case 'sent':
      break;
  }

  // A running session: header with "End check", main area, admin and chat.
  const sent = model.phase === 'sent';
  const runningStage =
    model.phase === 'scanning' ? model.scan.stages.find((s) => s.state === 'running')?.stage : undefined;
  return (
    <div className="app">
      <SessionHeader domain={model.domain} sent={sent} left={left} onEnd={askEnd} />
      {model.expiring && left !== null && <ExpiryBanner left={left} />}
      <div className="session">
        {model.phase === 'scanning' && <Scanning scan={model.scan} />}
        {model.phase === 'sent' && <Sent load={loadSent} />}
        {model.phase === 'error' && (
          <ErrorScreen
            kind={model.error}
            detail={model.detail}
            version={model.version}
            sessionActive
            onRetry={() => void backend.retry()}
            onClose={() => void backend.close()}
            onEnd={askEnd}
          />
        )}
        <ChatPanel
          admin={model.admin}
          chat={model.chat}
          enabled={model.chat_enabled}
          onSend={(text) => backend.sendChat(text)}
        />
      </div>
      {confirmEnd && (
        <EndDialog
          stage={t(`stage.${runningStage ?? 'upload'}`)}
          sent={sent}
          onCancel={cancelEnd}
          onConfirm={() => {
            setConfirmEnd(false);
            void backend.endCheck();
          }}
        />
      )}
    </div>
  );
}
