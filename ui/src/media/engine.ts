// The live media of one session (DESIGN §7.4, D42): the screen and microphone
// published over WHIP, the admin's voice over WHEP, reconnection, and the state
// Rust reports in /state. A failure here never touches the scan.

import type { Backend } from '../ipc';
import type { IceServer, MediaStatus, MicrophoneState } from '../types';
import {
  captureScreen,
  openMic,
  WindowChosen,
  type MicDevice,
  type Platform,
  type ScreenCapture,
} from './capture';
import type { Meter } from './waveform';
import { listen } from './whep';
import { publish, simulcastLayers, type Senders } from './whip';

export type TalkMode = 'voice' | 'chat';
export type MicState = 'off' | 'starting' | 'on' | 'muted' | 'unavailable';
export type LinkState = 'idle' | 'connecting' | 'connected' | 'retrying';

export interface LiveState {
  mode: TalkMode;
  mic: MicState;
  mics: MicDevice[];
  micDevice: string | null;
  /** A whole monitor is being streamed. */
  sharing: boolean;
  /** The system picker is open. */
  picking: boolean;
  /** Why the last pick did not change the screen. */
  notice: 'window' | 'cancelled' | null;
  /** The screen was shared once: setup is over. */
  setupDone: boolean;
  publishing: LinkState;
  listening: LinkState;
  /** The admin's voice is audible (the player can mute it). */
  adminVoice: boolean;
}

export const INITIAL_STATE: LiveState = {
  mode: 'voice',
  mic: 'off',
  mics: [],
  micDevice: null,
  sharing: false,
  picking: false,
  notice: null,
  setupDone: false,
  publishing: 'idle',
  listening: 'idle',
  adminVoice: true,
};

/** Waits before reconnecting: quick at first, then every 30 s. */
const RETRY_MS = [2000, 5000, 10_000, 20_000, 30_000];
/** A `disconnected` peer often recovers on its own. */
const RECOVER_MS = 8000;

interface Speaker {
  setMuted(muted: boolean): void;
  stop(): void;
}

export class LiveMedia {
  private state: LiveState = INITIAL_STATE;
  private readonly listeners = new Set<() => void>();
  private mic: MediaStreamTrack | null = null;
  private micMeter: Meter | null = null;
  private screen: ScreenCapture | null = null;
  private seq = 0;
  private publisher: RTCPeerConnection | null = null;
  private senders: Senders | null = null;
  private publishRetries = 0;
  private publishTimer: ReturnType<typeof setTimeout> | undefined;
  private listener: RTCPeerConnection | null = null;
  private speaker: Speaker | null = null;
  private adminMeter: Meter | null = null;
  private listenRetries = 0;
  private listenTimer: ReturnType<typeof setTimeout> | undefined;
  private adminPresent = false;
  private disposed = false;
  private lastStatus = '';

  constructor(
    private readonly backend: Backend,
    private readonly iceServers: IceServer[],
    private readonly platform: Platform,
    /** How long ICE candidates are gathered (tests: 0). */
    private readonly iceMs?: number,
  ) {}

  // --- for React (useSyncExternalStore) and the meters ---

  subscribe = (listener: () => void) => {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  };
  snapshot = () => this.state;
  micLevel = () => (this.state.mic === 'on' ? (this.micMeter?.level() ?? 0) : 0);
  adminLevel = () => (this.state.adminVoice ? (this.adminMeter?.level() ?? 0) : 0);

  private set(patch: Partial<LiveState>) {
    if (this.disposed) return;
    this.state = { ...this.state, ...patch };
    this.listeners.forEach((l) => l());
    this.report();
  }

  /** To Rust, which posts /state at once (D42); only on change. */
  private report() {
    const s = this.state;
    const microphone: MicrophoneState =
      s.mode === 'chat' ? 'chat_only' : s.mic === 'unavailable' ? 'unavailable' : s.mic === 'muted' ? 'muted' : 'on';
    const status: MediaStatus = {
      publishing: s.publishing === 'connected',
      listening: s.listening === 'connected',
      microphone,
      screen:
        this.screen && s.sharing
          ? { label: this.screen.label, width: this.screen.width, height: this.screen.height, seq: this.seq }
          : null,
    };
    const key = JSON.stringify(status);
    if (key === this.lastStatus) return;
    this.lastStatus = key;
    void this.backend.mediaStatus(status).catch(() => undefined);
  }

  start() {
    void this.refreshMics();
    if (this.state.mode === 'voice') void this.startMic();
    void this.startListening();
  }

  dispose() {
    this.disposed = true;
    clearTimeout(this.publishTimer);
    clearTimeout(this.listenTimer);
    this.publisher?.close();
    this.listener?.close();
    this.screen?.track.stop();
    this.mic?.stop();
    this.micMeter?.stop();
    this.adminMeter?.stop();
    this.speaker?.stop();
    this.listeners.clear();
  }

  // --- microphone ---

  private async refreshMics() {
    try {
      const mics = await this.platform.mics();
      const current = mics.some((m) => m.id === this.state.micDevice) ? this.state.micDevice : (mics[0]?.id ?? null);
      this.set({ mics, micDevice: current });
    } catch {
      // The list is a convenience: the default device still works.
    }
  }

  async setMode(mode: TalkMode) {
    if (mode === this.state.mode) return;
    this.set({ mode });
    if (mode === 'voice') await this.startMic();
    else this.useMic(null, 'off');
  }

  async selectMic(id: string) {
    this.set({ micDevice: id });
    if (this.state.mode === 'voice') await this.startMic();
  }

  /** Mute and unmute; from "only chat" or "unavailable" it tries voice again. */
  toggleMic() {
    if (this.state.mode === 'chat') return void this.setMode('voice');
    if (!this.mic || this.state.mic === 'unavailable') return void this.startMic();
    const muted = this.state.mic !== 'muted';
    this.mic.enabled = !muted;
    this.set({ mic: muted ? 'muted' : 'on' });
  }

  private async startMic() {
    this.set({ mic: 'starting' });
    try {
      const track = await openMic(this.platform, this.state.micDevice);
      if (this.disposed || this.state.mode !== 'voice') {
        track.stop();
        return;
      }
      this.useMic(track, 'on');
      // Device names appear once the microphone is allowed.
      void this.refreshMics();
    } catch {
      this.useMic(null, 'unavailable');
    }
  }

  private useMic(track: MediaStreamTrack | null, state: MicState) {
    const old = this.mic;
    this.mic = track;
    this.micMeter?.stop();
    this.micMeter = track ? this.platform.meter(track) : null;
    if (this.senders) void this.senders.audio.replaceTrack(track).catch(() => undefined);
    if (old && old !== track) old.stop();
    this.set({ mic: state });
  }

  // --- screen ---

  /** Opens the system picker (needs the click that calls it). */
  async shareScreen() {
    if (this.state.picking || this.disposed) return;
    this.set({ picking: true, notice: null });
    let capture: ScreenCapture;
    try {
      capture = await captureScreen(this.platform);
    } catch (e) {
      // A cancelled switch keeps the monitor already shown.
      this.set({ picking: false, notice: e instanceof WindowChosen ? 'window' : 'cancelled' });
      return;
    }
    if (this.disposed) {
      capture.track.stop();
      return;
    }
    const old = this.screen;
    this.screen = capture;
    this.seq += 1;
    capture.track.addEventListener('ended', () => {
      // "Stop sharing" in the browser's bar, or the monitor was unplugged.
      if (this.screen === capture) this.set({ sharing: false });
    });
    if (this.senders) {
      // DESIGN §7.4: a new monitor without a new offer.
      await this.switchTrack(this.senders.video, capture);
    } else {
      void this.startPublishing();
    }
    if (old) old.track.stop();
    this.set({ picking: false, sharing: true, setupDone: true });
  }

  private async switchTrack(sender: RTCRtpSender, capture: ScreenCapture) {
    try {
      await sender.replaceTrack(capture.track);
      const params = sender.getParameters();
      const layers = simulcastLayers(capture.height);
      params.encodings?.forEach((encoding, i) => {
        encoding.scaleResolutionDownBy = layers[i]?.scaleResolutionDownBy ?? encoding.scaleResolutionDownBy;
      });
      await sender.setParameters(params);
    } catch {
      this.retryPublishing();
    }
  }

  // --- WHIP ---

  private async startPublishing() {
    if (!this.screen || this.disposed) return;
    clearTimeout(this.publishTimer);
    this.closePublisher();
    this.set({ publishing: 'connecting' });
    const peer = this.platform.peer({ iceServers: this.iceServers });
    this.publisher = peer;
    peer.addEventListener('connectionstatechange', () => this.onPublisher(peer));
    try {
      const mic = this.state.mode === 'voice' ? this.mic : null;
      const senders = await publish(
        peer,
        { track: this.screen.track, height: this.screen.height },
        mic,
        (sdp) => this.backend.mediaNegotiate('publish', sdp),
        this.iceMs,
      );
      if (peer !== this.publisher) return;
      this.senders = senders;
      if (peer.connectionState === 'connected') this.onPublisher(peer);
    } catch {
      if (peer === this.publisher) this.retryPublishing();
    }
  }

  private onPublisher(peer: RTCPeerConnection) {
    if (peer !== this.publisher) return;
    if (peer.connectionState === 'connected') {
      this.publishRetries = 0;
      clearTimeout(this.publishTimer);
      this.set({ publishing: 'connected' });
    } else if (peer.connectionState === 'failed') {
      this.retryPublishing();
    } else if (peer.connectionState === 'disconnected') {
      this.set({ publishing: 'retrying' });
      clearTimeout(this.publishTimer);
      this.publishTimer = setTimeout(() => {
        if (peer === this.publisher && peer.connectionState !== 'connected') this.retryPublishing();
      }, RECOVER_MS);
    }
  }

  private retryPublishing() {
    if (this.disposed) return;
    this.closePublisher();
    this.set({ publishing: 'retrying' });
    const delay = RETRY_MS[Math.min(this.publishRetries++, RETRY_MS.length - 1)];
    this.publishTimer = setTimeout(() => void this.startPublishing(), delay);
  }

  private closePublisher() {
    this.publisher?.close();
    this.publisher = null;
    this.senders = null;
  }

  // --- WHEP ---

  /** `admin_joined`: the admin's stream should exist now. */
  setAdminPresent(present: boolean) {
    const joined = present && !this.adminPresent;
    this.adminPresent = present;
    if (joined && this.state.listening !== 'connected') {
      this.listenRetries = 0;
      void this.startListening();
    }
  }

  toggleAdminVoice() {
    const on = !this.state.adminVoice;
    this.speaker?.setMuted(!on);
    this.set({ adminVoice: on });
  }

  private async startListening() {
    if (this.disposed) return;
    clearTimeout(this.listenTimer);
    this.closeListener();
    this.set({ listening: 'connecting' });
    const peer = this.platform.peer({ iceServers: this.iceServers });
    this.listener = peer;
    peer.addEventListener('connectionstatechange', () => this.onListener(peer));
    try {
      await listen(
        peer,
        (sdp) => this.backend.mediaNegotiate('listen', sdp),
        (track) => this.onAdminTrack(peer, track),
        this.iceMs,
      );
      if (peer === this.listener && peer.connectionState === 'connected') this.onListener(peer);
    } catch {
      if (peer === this.listener) this.retryListening();
    }
  }

  private onAdminTrack(peer: RTCPeerConnection, track: MediaStreamTrack) {
    if (peer !== this.listener) return;
    this.speaker?.stop();
    this.adminMeter?.stop();
    this.speaker = this.platform.speaker(track);
    this.speaker.setMuted(!this.state.adminVoice);
    this.adminMeter = this.platform.meter(track);
  }

  private onListener(peer: RTCPeerConnection) {
    if (peer !== this.listener) return;
    if (peer.connectionState === 'connected') {
      this.listenRetries = 0;
      clearTimeout(this.listenTimer);
      this.set({ listening: 'connected' });
    } else if (peer.connectionState === 'failed') {
      this.retryListening();
    } else if (peer.connectionState === 'disconnected') {
      clearTimeout(this.listenTimer);
      this.listenTimer = setTimeout(() => {
        if (peer === this.listener && peer.connectionState !== 'connected') this.retryListening();
      }, RECOVER_MS);
    }
  }

  /**
   * The admin's stream may not exist yet (a media server answers 404 until
   * they publish): retry while they are in the session, else wait for them.
   */
  private retryListening() {
    if (this.disposed) return;
    this.closeListener();
    if (!this.adminPresent) {
      this.set({ listening: 'idle' });
      return;
    }
    this.set({ listening: 'retrying' });
    const delay = RETRY_MS[Math.min(this.listenRetries++, RETRY_MS.length - 1)];
    this.listenTimer = setTimeout(() => void this.startListening(), delay);
  }

  private closeListener() {
    this.listener?.close();
    this.listener = null;
    this.speaker?.stop();
    this.speaker = null;
    this.adminMeter?.stop();
    this.adminMeter = null;
  }
}
