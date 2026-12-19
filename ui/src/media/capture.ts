// Screen and microphone capture (DESIGN §7.4, D9): one whole monitor, never a
// window or a tab; the microphone with echo cancellation.

import { analyserMeter, type Meter } from './waveform';

export interface MicDevice {
  id: string;
  label: string;
}

/** The player picked a window or a tab instead of a whole screen. */
export class WindowChosen extends Error {
  constructor() {
    super('a window was chosen instead of a screen');
    this.name = 'WindowChosen';
  }
}

/** The player closed the picker without choosing. */
export class PickerCancelled extends Error {
  constructor() {
    super('screen picker cancelled');
    this.name = 'PickerCancelled';
  }
}

export interface ScreenCapture {
  track: MediaStreamTrack;
  /** `track.label`: Rust may recognise the monitor by it. */
  label: string;
  /** Native size of the source (no constraints asked): matched against monitors. */
  width: number;
  height: number;
}

/** Browser primitives the media engine needs; tests pass fakes. */
export interface Platform {
  displayMedia(): Promise<MediaStream>;
  userMedia(deviceId: string | null): Promise<MediaStream>;
  mics(): Promise<MicDevice[]>;
  peer(config: RTCConfiguration): RTCPeerConnection;
  meter(track: MediaStreamTrack): Meter;
  /** Plays the admin's voice; muting keeps the connection. */
  speaker(track: MediaStreamTrack): { setMuted(muted: boolean): void; stop(): void };
}

export async function captureScreen(platform: Platform): Promise<ScreenCapture> {
  let stream: MediaStream;
  try {
    stream = await platform.displayMedia();
  } catch (e) {
    if (e instanceof DOMException && (e.name === 'NotAllowedError' || e.name === 'AbortError')) {
      throw new PickerCancelled();
    }
    throw e;
  }
  const track = stream.getVideoTracks()[0];
  if (!track) throw new PickerCancelled();
  const settings = track.getSettings() as MediaTrackSettings & { displaySurface?: string };
  // `displaySurface: "monitor"` in the request is only a preference (P0): check.
  if (settings.displaySurface !== 'monitor') {
    stream.getTracks().forEach((t) => t.stop());
    throw new WindowChosen();
  }
  track.contentHint = 'detail';
  return {
    track,
    label: track.label,
    width: settings.width ?? 0,
    height: settings.height ?? 0,
  };
}

export async function openMic(platform: Platform, deviceId: string | null): Promise<MediaStreamTrack> {
  const stream = await platform.userMedia(deviceId);
  const track = stream.getAudioTracks()[0];
  if (!track) throw new Error('no audio track');
  return track;
}

/** The real browser (WebView2). */
export const browserPlatform: Platform = {
  displayMedia: () =>
    navigator.mediaDevices.getDisplayMedia({
      video: { displaySurface: 'monitor', frameRate: { max: 15 } },
      audio: false,
      // Chromium-only options: keep this window and tabs out, no system sound.
      selfBrowserSurface: 'exclude',
      surfaceSwitching: 'exclude',
      monitorTypeSurfaces: 'include',
      systemAudio: 'exclude',
    } as DisplayMediaStreamOptions),
  userMedia: (deviceId) =>
    navigator.mediaDevices.getUserMedia({
      audio: {
        deviceId: deviceId ? { exact: deviceId } : undefined,
        echoCancellation: true,
        noiseSuppression: true,
        autoGainControl: true,
      },
      video: false,
    }),
  mics: async () =>
    (await navigator.mediaDevices.enumerateDevices())
      .filter((d) => d.kind === 'audioinput' && d.deviceId !== 'communications')
      .map((d) => ({ id: d.deviceId, label: d.label })),
  peer: (config) => new RTCPeerConnection(config),
  meter: (track) => analyserMeter(new MediaStream([track])),
  speaker: (track) => {
    const audio = new Audio();
    audio.srcObject = new MediaStream([track]);
    audio.autoplay = true;
    void audio.play().catch(() => undefined);
    return {
      setMuted: (muted) => {
        audio.muted = muted;
      },
      stop: () => {
        audio.pause();
        audio.srcObject = null;
      },
    };
  },
};
