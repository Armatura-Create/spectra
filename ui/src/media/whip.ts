// WHIP (RFC 9725) for the player's screen and microphone. The page builds the
// offer; Rust posts it to the media server with the token (DESIGN §7.4) and
// returns the answer. No trickle ICE: the offer goes out with its candidates.

/** One SDP exchange through Rust. */
export type Negotiate = (sdp: string) => Promise<string>;

/** Candidates are gathered within this time; slower ones are left out. */
const ICE_WAIT_MS = 3000;

/** DESIGN §7.4: `h` up to 1080p for live, `l` at half size for the recording. */
export function simulcastLayers(height: number): RTCRtpEncodingParameters[] {
  const scale = Math.max(1, height / 1080);
  return [
    { rid: 'h', scaleResolutionDownBy: scale, maxBitrate: 2_500_000, maxFramerate: 15 },
    { rid: 'l', scaleResolutionDownBy: scale * 2, maxBitrate: 300_000, maxFramerate: 5 },
  ];
}

/** Hardware H.264 first, the rest (VP8) as fallback. */
function preferH264(transceiver: RTCRtpTransceiver) {
  if (typeof RTCRtpSender === 'undefined') return;
  const codecs = RTCRtpSender.getCapabilities?.('video')?.codecs;
  if (!codecs || !transceiver.setCodecPreferences) return;
  const h264 = (c: RTCRtpCodec) => c.mimeType.toLowerCase() === 'video/h264';
  transceiver.setCodecPreferences([...codecs.filter(h264), ...codecs.filter((c) => !h264(c))]);
}

export function iceGathered(peer: RTCPeerConnection, ms = ICE_WAIT_MS): Promise<void> {
  if (peer.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(resolve, ms);
    peer.addEventListener('icegatheringstatechange', () => {
      if (peer.iceGatheringState === 'complete') {
        clearTimeout(timer);
        resolve();
      }
    });
  });
}

/** Offer → (Rust) → answer, on a peer whose transceivers are set up. */
export async function exchange(peer: RTCPeerConnection, negotiate: Negotiate, iceMs?: number) {
  await peer.setLocalDescription(await peer.createOffer());
  await iceGathered(peer, iceMs);
  const offer = peer.localDescription?.sdp;
  if (!offer) throw new Error('no local description');
  const answer = await negotiate(offer);
  await peer.setRemoteDescription({ type: 'answer', sdp: answer });
}

export interface Senders {
  video: RTCRtpSender;
  audio: RTCRtpSender;
}

/**
 * Publishes the screen (simulcast) and the microphone. The audio sender exists
 * even without a microphone ("only chat"), so voice can be switched on later
 * with `replaceTrack`, without a new offer.
 */
export async function publish(
  peer: RTCPeerConnection,
  screen: { track: MediaStreamTrack; height: number },
  mic: MediaStreamTrack | null,
  negotiate: Negotiate,
  iceMs?: number,
): Promise<Senders> {
  const video = peer.addTransceiver(screen.track, {
    direction: 'sendonly',
    sendEncodings: simulcastLayers(screen.height),
  });
  preferH264(video);
  const audio = peer.addTransceiver(mic ?? 'audio', { direction: 'sendonly' });
  await exchange(peer, negotiate, iceMs);
  return { video: video.sender, audio: audio.sender };
}
