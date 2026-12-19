// Test doubles for the media engine: jsdom has no WebRTC, no capture and no
// audio. Only imported by tests; never part of the app bundle.

import type { MicDevice, Platform } from './capture';

type Listener = (event?: unknown) => void;

class Events {
  private readonly listeners = new Map<string, Listener[]>();
  addEventListener(type: string, listener: Listener) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  emit(type: string, event?: unknown) {
    (this.listeners.get(type) ?? []).forEach((l) => l(event));
  }
}

export class FakeTrack extends Events {
  enabled = true;
  readyState: 'live' | 'ended' = 'live';
  contentHint = '';
  constructor(
    readonly kind: 'audio' | 'video',
    readonly label = '',
    private readonly settings: Record<string, unknown> = {},
  ) {
    super();
  }
  getSettings() {
    return this.settings;
  }
  stop() {
    this.readyState = 'ended';
  }
  /** The browser stops the capture ("Stop sharing", monitor unplugged). */
  end() {
    this.stop();
    this.emit('ended');
  }
}

export class FakeSender {
  track: unknown = null;
  params: { encodings: { scaleResolutionDownBy?: number }[] } = { encodings: [{}, {}] };
  async replaceTrack(track: unknown) {
    this.track = track;
  }
  getParameters() {
    return this.params;
  }
  async setParameters(params: FakeSender['params']) {
    this.params = params;
  }
}

export class FakePeer extends Events {
  connectionState = 'new';
  iceGatheringState = 'complete';
  localDescription: { type: string; sdp: string } | null = null;
  remoteSdp: string | null = null;
  closed = false;
  readonly transceivers: {
    kind: string;
    direction?: string;
    sender: FakeSender;
    sendEncodings?: RTCRtpEncodingParameters[];
  }[] = [];
  constructor(readonly config: RTCConfiguration) {
    super();
  }
  addTransceiver(trackOrKind: FakeTrack | string, init: RTCRtpTransceiverInit) {
    const sender = new FakeSender();
    sender.track = typeof trackOrKind === 'string' ? null : trackOrKind;
    const transceiver = {
      kind: typeof trackOrKind === 'string' ? trackOrKind : trackOrKind.kind,
      direction: init.direction,
      sender,
      sendEncodings: init.sendEncodings,
      setCodecPreferences: () => undefined,
    };
    this.transceivers.push(transceiver);
    return transceiver;
  }
  async createOffer() {
    return { type: 'offer', sdp: `v=0\r\na=fake:${this.transceivers.map((t) => t.kind).join(',')}\r\n` };
  }
  async setLocalDescription(description: { type: string; sdp: string }) {
    this.localDescription = description;
  }
  async setRemoteDescription(description: { sdp: string }) {
    this.remoteSdp = description.sdp;
  }
  setState(state: 'connected' | 'disconnected' | 'failed') {
    this.connectionState = state;
    this.emit('connectionstatechange');
  }
  close() {
    this.closed = true;
    this.connectionState = 'closed';
  }
}

export interface FakeMedia {
  platform: Platform;
  peers: FakePeer[];
  /** What the next screen pick returns: a monitor, a window, or a cancel. */
  nextPick: 'monitor' | 'window' | 'cancel';
  screenSize: { width: number; height: number };
  micAllowed: boolean;
  mics: MicDevice[];
  micLevel: number;
  adminLevel: number;
}

export function fakeMedia(): FakeMedia {
  const media: FakeMedia = {
    peers: [],
    nextPick: 'monitor',
    screenSize: { width: 1920, height: 1080 },
    micAllowed: true,
    mics: [{ id: 'mic-1', label: 'Headset' }],
    micLevel: 0.5,
    adminLevel: 0,
    platform: {
      displayMedia: async () => {
        if (media.nextPick === 'cancel') throw new DOMException('Permission denied', 'NotAllowedError');
        const surface = media.nextPick === 'monitor' ? 'monitor' : 'window';
        const track = new FakeTrack('video', 'screen:65537:0', { displaySurface: surface, ...media.screenSize });
        return { getVideoTracks: () => [track], getTracks: () => [track] } as unknown as MediaStream;
      },
      userMedia: async () => {
        if (!media.micAllowed) throw new DOMException('Permission denied', 'NotAllowedError');
        const track = new FakeTrack('audio', 'Headset');
        return { getAudioTracks: () => [track] } as unknown as MediaStream;
      },
      mics: async () => media.mics,
      peer: (config) => {
        const peer = new FakePeer(config);
        media.peers.push(peer);
        return peer as unknown as RTCPeerConnection;
      },
      meter: (track) => ({
        level: () => ((track as unknown as FakeTrack).kind === 'audio' && track.label === 'Headset' ? media.micLevel : media.adminLevel),
        stop: () => undefined,
      }),
      speaker: () => ({ setMuted: () => undefined, stop: () => undefined }),
    },
  };
  return media;
}

/** Lets pending promises and their `then`s run. */
export const settle = () => new Promise((resolve) => setTimeout(resolve, 0));
