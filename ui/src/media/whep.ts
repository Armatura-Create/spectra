// WHEP (draft-ietf-wish-whep) for the admin's voice: receive-only audio. The
// SDP goes through Rust like WHIP's (DESIGN §7.4).

import { exchange, type Negotiate } from './whip';

/** Subscribes; `onTrack` gets the admin's audio when it arrives. */
export async function listen(
  peer: RTCPeerConnection,
  negotiate: Negotiate,
  onTrack: (track: MediaStreamTrack) => void,
  iceMs?: number,
): Promise<void> {
  peer.addTransceiver('audio', { direction: 'recvonly' });
  peer.addEventListener('track', (event) => onTrack(event.track));
  await exchange(peer, negotiate, iceMs);
}
