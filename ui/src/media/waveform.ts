// Audio levels for the meters: the player's microphone and the admin's voice
// (DESIGN §7.4: `AnalyserNode` on the track). Nothing leaves the page.

import { useEffect, useState } from 'react';

export interface Meter {
  /** RMS level of the last ~10 ms, scaled to 0..1. */
  level(): number;
  stop(): void;
}

export function analyserMeter(stream: MediaStream): Meter {
  const context = new AudioContext();
  const analyser = context.createAnalyser();
  analyser.fftSize = 512;
  const source = context.createMediaStreamSource(stream);
  source.connect(analyser);
  const samples = new Float32Array(analyser.fftSize);
  return {
    level() {
      analyser.getFloatTimeDomainData(samples);
      let sum = 0;
      for (const v of samples) sum += v * v;
      // Speech sits around 0.05–0.2 RMS: stretch it over the meter.
      return Math.min(1, Math.sqrt(sum / samples.length) * 5);
    },
    stop() {
      source.disconnect();
      void context.close();
    },
  };
}

/** Polls `read` on animation frames (a few times a second with reduced motion). */
export function useLevel(read: (() => number) | null): number {
  const [level, setLevel] = useState(0);
  useEffect(() => {
    if (!read) {
      setLevel(0);
      return;
    }
    const reduced = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches ?? false;
    const every = reduced ? 250 : 50;
    let last = 0;
    let frame = 0;
    const tick = (now: number) => {
      if (now - last >= every) {
        last = now;
        setLevel(read());
      }
      frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [read]);
  return level;
}

/** How many of `bars` are lit for `level`. */
export const litBars = (level: number, bars: number) => Math.round(Math.min(1, Math.max(0, level)) * bars);

/** Someone is talking: above the noise floor. */
export const SPEAKING = 0.12;
