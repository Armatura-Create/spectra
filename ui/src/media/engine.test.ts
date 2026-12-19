import { describe, expect, it, vi } from 'vitest';

import type { Backend } from '../ipc';
import type { MediaStatus } from '../types';
import { LiveMedia } from './engine';
import { FakeTrack, fakeMedia, settle } from './fakes';
import { simulcastLayers } from './whip';

function backend() {
  const statuses: MediaStatus[] = [];
  const negotiated: { kind: string; sdp: string }[] = [];
  const b = {
    mediaNegotiate: vi.fn(async (kind: 'publish' | 'listen', sdp: string) => {
      negotiated.push({ kind, sdp });
      return `v=0\r\na=answer:${kind}\r\n`;
    }),
    mediaStatus: vi.fn(async (status: MediaStatus) => {
      statuses.push(status);
    }),
  } as unknown as Backend & { mediaNegotiate: ReturnType<typeof vi.fn> };
  return { b, statuses, negotiated };
}

const last = <T,>(list: T[]) => list[list.length - 1]!;

describe('live media engine', () => {
  it('publishes the screen and the microphone through Rust (WHIP)', async () => {
    const media = fakeMedia();
    const { b, statuses, negotiated } = backend();
    const engine = new LiveMedia(b, [{ urls: ['stun:stun.example'] }], media.platform, 0);
    engine.start();
    await settle();
    expect(engine.snapshot().mic).toBe('on');
    // The microphone check is local: nothing was published yet.
    expect(negotiated.filter((n) => n.kind === 'publish')).toEqual([]);

    await engine.shareScreen();
    await settle();
    const publisher = media.peers.find((p) => p.transceivers.some((t) => t.kind === 'video'))!;
    expect(publisher.config.iceServers).toEqual([{ urls: ['stun:stun.example'] }]);
    // Simulcast screen track and the microphone, offered as one WHIP session.
    expect(publisher.transceivers.map((t) => [t.kind, t.direction])).toEqual([
      ['video', 'sendonly'],
      ['audio', 'sendonly'],
    ]);
    expect(publisher.transceivers[0]!.sendEncodings!.map((e) => e.rid)).toEqual(['h', 'l']);
    const offer = negotiated.find((n) => n.kind === 'publish')!;
    expect(offer.sdp).toBe(publisher.localDescription!.sdp);
    expect(publisher.remoteSdp).toContain('a=answer:publish');

    publisher.setState('connected');
    expect(last(statuses)).toEqual({
      publishing: true,
      listening: false,
      microphone: 'on',
      screen: { label: 'screen:65537:0', width: 1920, height: 1080, seq: 1 },
    });
    engine.dispose();
  });

  it('refuses a window instead of a whole screen', async () => {
    const media = fakeMedia();
    media.nextPick = 'window';
    const { b, negotiated } = backend();
    const engine = new LiveMedia(b, [], media.platform, 0);
    await engine.shareScreen();
    expect(engine.snapshot().notice).toBe('window');
    expect(engine.snapshot().sharing).toBe(false);
    expect(negotiated.filter((n) => n.kind === 'publish')).toEqual([]);
  });

  it('switches monitors without a new offer and keeps the old one on cancel', async () => {
    const media = fakeMedia();
    const { b, negotiated, statuses } = backend();
    const engine = new LiveMedia(b, [], media.platform, 0);
    await engine.shareScreen();
    await settle();
    const publisher = media.peers.find((p) => p.transceivers.some((t) => t.kind === 'video'))!;
    publisher.setState('connected');

    media.screenSize = { width: 3840, height: 2160 };
    await engine.shareScreen();
    const video = publisher.transceivers[0]!.sender;
    expect((video.track as FakeTrack).getSettings()).toMatchObject({ width: 3840 });
    // A 4K monitor is scaled to 1080p for live and half that for the recording.
    expect(video.params.encodings.map((e) => e.scaleResolutionDownBy)).toEqual([2, 4]);
    expect(negotiated.filter((n) => n.kind === 'publish')).toHaveLength(1);
    expect(last(statuses).screen?.seq).toBe(2);

    media.nextPick = 'cancel';
    await engine.shareScreen();
    expect(engine.snapshot()).toMatchObject({ sharing: true, notice: 'cancelled' });
    engine.dispose();
  });

  it('chat only sends no microphone, and the admin sees it (D42)', async () => {
    const media = fakeMedia();
    const { b, statuses } = backend();
    const engine = new LiveMedia(b, [], media.platform, 0);
    engine.start();
    await settle();
    await engine.setMode('chat');
    await engine.shareScreen();
    await settle();
    const publisher = media.peers.find((p) => p.transceivers.some((t) => t.kind === 'video'))!;
    expect(publisher.transceivers[1]!.sender.track).toBeNull();
    expect(last(statuses).microphone).toBe('chat_only');

    // Back to voice: the microphone joins the same connection.
    engine.toggleMic();
    await settle();
    expect(publisher.transceivers[1]!.sender.track).toBeInstanceOf(FakeTrack);
    engine.toggleMic();
    expect(last(statuses).microphone).toBe('muted');
    engine.dispose();
  });

  it('reports a microphone Windows does not allow', async () => {
    const media = fakeMedia();
    media.micAllowed = false;
    const { b, statuses } = backend();
    const engine = new LiveMedia(b, [], media.platform, 0);
    engine.start();
    await settle();
    expect(engine.snapshot().mic).toBe('unavailable');
    expect(last(statuses).microphone).toBe('unavailable');
    engine.dispose();
  });

  it('listens to the admin once they join, and retries while they stay', async () => {
    vi.useFakeTimers();
    try {
      const media = fakeMedia();
      const { b } = backend();
      let answers = 0;
      b.mediaNegotiate = vi.fn(async (kind: string) => {
        // The admin's stream does not exist yet: the media server refuses.
        if (kind === 'listen' && answers++ < 1) throw new Error('404 no stream');
        return 'v=0\r\n';
      });
      const engine = new LiveMedia(b, [], media.platform, 0);
      engine.start();
      await vi.advanceTimersByTimeAsync(0);
      // Not in the session: no retry loop.
      expect(engine.snapshot().listening).toBe('idle');
      engine.setAdminPresent(true);
      await vi.advanceTimersByTimeAsync(0);
      const listener = media.peers.filter((p) => p.transceivers.some((t) => t.direction === 'recvonly')).at(-1)!;
      expect(listener.remoteSdp).toBe('v=0\r\n');
      listener.emit('track', { track: new FakeTrack('audio', 'admin') });
      listener.setState('connected');
      expect(engine.snapshot().listening).toBe('connected');

      // The connection drops for good: a new subscription after a pause.
      listener.setState('failed');
      expect(engine.snapshot().listening).toBe('retrying');
      await vi.advanceTimersByTimeAsync(2000);
      expect(media.peers.filter((p) => p.transceivers.some((t) => t.direction === 'recvonly'))).toHaveLength(3);
      engine.dispose();
    } finally {
      vi.useRealTimers();
    }
  });

  it('the browser stopping the capture is reported', async () => {
    const media = fakeMedia();
    const { b, statuses } = backend();
    const engine = new LiveMedia(b, [], media.platform, 0);
    await engine.shareScreen();
    await settle();
    const video = media.peers.find((p) => p.transceivers.some((t) => t.kind === 'video'))!.transceivers[0]!;
    (video.sender.track as FakeTrack).end();
    expect(engine.snapshot().sharing).toBe(false);
    expect(last(statuses).screen).toBeNull();
    engine.dispose();
  });
});

describe('simulcast layers', () => {
  it('caps live at 1080 lines and records at half of that', () => {
    expect(simulcastLayers(1080).map((l) => l.scaleResolutionDownBy)).toEqual([1, 2]);
    expect(simulcastLayers(720).map((l) => l.scaleResolutionDownBy)).toEqual([1, 2]);
    expect(simulcastLayers(2160).map((l) => l.scaleResolutionDownBy)).toEqual([2, 4]);
  });
});
