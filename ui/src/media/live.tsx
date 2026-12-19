// React access to the session's live media: the engine (actions) and its state.

import { createContext, useContext, useSyncExternalStore } from 'react';

import { INITIAL_STATE, type LiveMedia, type LiveState } from './engine';

export const LiveContext = createContext<LiveMedia | null>(null);

const noSubscribe = () => () => undefined;
const initial = () => INITIAL_STATE;

/** `null` when the session has no live media. */
export function useLive(): { engine: LiveMedia; state: LiveState } | null {
  const engine = useContext(LiveContext);
  const state = useSyncExternalStore(engine?.subscribe ?? noSubscribe, engine?.snapshot ?? initial);
  return engine ? { engine, state } : null;
}
