'use strict';
// P0 spike (throwaway). Every observation goes to spike-log.jsonl through `log`.

const { invoke } = window.__TAURI__.core;
const $ = (id) => document.getElementById(id);
const MTX = 'http://127.0.0.1:8889';
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const SIMULCAST = [
  { rid: 'h', maxBitrate: 2_500_000, maxFramerate: 15 },
  { rid: 'l', scaleResolutionDownBy: 2, maxBitrate: 300_000, maxFramerate: 5 },
];

function show(text) {
  const out = $('out');
  out.textContent += text + '\n';
  out.scrollTop = out.scrollHeight;
}
function status(text) { $('status').textContent = text; }
async function log(kind, data) {
  show(`${kind}: ${JSON.stringify(data)}`);
  try { await invoke('log', { kind, data }); } catch (e) { show(`log failed: ${e}`); }
}
const err = (e) => `${e && e.name ? e.name + ': ' : ''}${e && e.message ? e.message : e}`;
window.addEventListener('error', (e) => log('js_error', { message: e.message }));
window.addEventListener('unhandledrejection', (e) => log('js_rejection', { reason: err(e.reason) }));

let screen = null;

// ---------- capture ----------

async function captureScreen() {
  const t0 = performance.now();
  try {
    const stream = await navigator.mediaDevices.getDisplayMedia({
      video: { displaySurface: 'monitor', frameRate: { max: 15 } },
      audio: false,
      selfBrowserSurface: 'exclude',
      surfaceSwitching: 'exclude',
      monitorTypeSurfaces: 'include',
      systemAudio: 'exclude',
    });
    const track = stream.getVideoTracks()[0];
    track.contentHint = 'detail';
    const s = track.getSettings();
    await log('screen', {
      ok: true, ms: Math.round(performance.now() - t0), label: track.label,
      display_surface: s.displaySurface, is_monitor: s.displaySurface === 'monitor',
      settings: s, capabilities: track.getCapabilities ? track.getCapabilities() : null,
    });
    $('preview').srcObject = stream;
    if (screen) screen.stop();
    screen = track;
    return track;
  } catch (e) {
    await log('screen', { ok: false, ms: Math.round(performance.now() - t0), error: err(e) });
    return null;
  }
}

async function captureMic(processing) {
  const t0 = performance.now();
  try {
    const stream = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: processing, noiseSuppression: processing, autoGainControl: processing },
    });
    const track = stream.getAudioTracks()[0];
    await log('mic', { ok: true, processing, ms: Math.round(performance.now() - t0), label: track.label, settings: track.getSettings() });
    return track;
  } catch (e) {
    await log('mic', { ok: false, processing, error: err(e) });
    return null;
  }
}

// ---------- WebRTC helpers ----------

function preferCodec(transceiver, mime) {
  const caps = RTCRtpSender.getCapabilities('video').codecs;
  const match = (c) => c.mimeType.toLowerCase() === mime.toLowerCase();
  transceiver.setCodecPreferences([...caps.filter(match), ...caps.filter((c) => !match(c))]);
}

async function iceComplete(pc, ms) {
  if (pc.iceGatheringState === 'complete') return;
  await Promise.race([
    new Promise((r) => pc.addEventListener('icegatheringstatechange', () => pc.iceGatheringState === 'complete' && r())),
    sleep(ms),
  ]);
}

async function connected(pc, ms) {
  const t0 = performance.now();
  while (performance.now() - t0 < ms) {
    if (pc.connectionState === 'connected') return true;
    if (pc.connectionState === 'failed') return false;
    await sleep(100);
  }
  return false;
}

function sdpLines(sdp, pattern) { return sdp.split('\r\n').filter((l) => pattern.test(l)); }

async function videoOut(pc) {
  const stats = await pc.getStats();
  const codecs = {};
  stats.forEach((s) => { if (s.type === 'codec') codecs[s.id] = s.mimeType; });
  const out = [];
  stats.forEach((s) => {
    if (s.type === 'outbound-rtp' && s.kind === 'video') {
      out.push({
        rid: s.rid ?? null, mid: s.mid, w: s.frameWidth, h: s.frameHeight, fps: s.framesPerSecond,
        bytes: s.bytesSent, frames: s.framesEncoded, encoder: s.encoderImplementation,
        hw: s.powerEfficientEncoder, codec: codecs[s.codecId], limit: s.qualityLimitationReason,
        active: s.active, scalability: s.scalabilityMode,
      });
    }
  });
  return out;
}

/** Two samples `ms` apart, with kbit/s per layer. */
async function videoRates(pc, ms) {
  const a = await videoOut(pc);
  await sleep(ms);
  const b = await videoOut(pc);
  return b.map((l) => {
    const before = a.find((x) => x.rid === l.rid && x.mid === l.mid);
    return { ...l, kbps: before ? Math.round(((l.bytes - before.bytes) * 8) / ms) : null };
  });
}

async function whipPublish(path, setup) {
  const pc = new RTCPeerConnection();
  setup(pc);
  await pc.setLocalDescription(await pc.createOffer());
  await iceComplete(pc, 3000);
  const offer = pc.localDescription.sdp;
  const answer = await invoke('negotiate', { url: `${MTX}/${path}/whip`, sdp: offer });
  await pc.setRemoteDescription({ type: 'answer', sdp: answer.sdp });
  const resource = answer.location ? new URL(answer.location, MTX).href : null;
  const ok = await connected(pc, 10000);
  return { pc, resource, ok, offer, answer: answer.sdp, status: answer.status };
}

async function whepRead(path, kinds) {
  const pc = new RTCPeerConnection();
  for (const k of kinds) pc.addTransceiver(k, { direction: 'recvonly' });
  const stream = new MediaStream();
  pc.ontrack = (e) => stream.addTrack(e.track);
  await pc.setLocalDescription(await pc.createOffer());
  await iceComplete(pc, 3000);
  const answer = await invoke('negotiate', { url: `${MTX}/${path}/whep`, sdp: pc.localDescription.sdp });
  await pc.setRemoteDescription({ type: 'answer', sdp: answer.sdp });
  const resource = answer.location ? new URL(answer.location, MTX).href : null;
  const ok = await connected(pc, 10000);
  return { pc, stream, resource, ok, status: answer.status };
}

async function close(session) {
  if (!session) return;
  if (session.resource) { try { await invoke('hangup', { url: session.resource }); } catch (_) { /* ignore */ } }
  session.pc.close();
}

// ---------- 1. simulcast inside WebView2 (loopback, no server) ----------

function addSimulcastRecv(answer, offer, rids) {
  const wanted = sdpLines(offer, /^a=extmap:\d+ urn:ietf:params:rtp-hdrext:sdes:(mid|rtp-stream-id|repaired-rtp-stream-id)$/);
  const out = [];
  let video = false;
  for (const line of answer.split('\r\n')) {
    if (line.startsWith('m=')) video = line.startsWith('m=video');
    out.push(line);
    if (video && line.startsWith('a=mid:')) {
      for (const ext of wanted) if (!answer.includes(ext.split(' ')[1])) out.push(ext);
      for (const r of rids) out.push(`a=rid:${r} recv`);
      out.push(`a=simulcast:recv ${rids.join(';')}`);
    }
  }
  return out.join('\r\n');
}

async function simulcastLoopback(track, mime) {
  const pc1 = new RTCPeerConnection();
  const pc2 = new RTCPeerConnection();
  pc1.onicecandidate = (e) => e.candidate && pc2.addIceCandidate(e.candidate).catch(() => {});
  pc2.onicecandidate = (e) => e.candidate && pc1.addIceCandidate(e.candidate).catch(() => {});
  try {
    const tr = pc1.addTransceiver(track, { direction: 'sendonly', sendEncodings: SIMULCAST });
    preferCodec(tr, mime);
    const offer = await pc1.createOffer();
    await pc1.setLocalDescription(offer);
    const plain = offer.sdp.split('\r\n').filter((l) => !/^a=(rid|simulcast):/.test(l)).join('\r\n');
    await pc2.setRemoteDescription({ type: 'offer', sdp: plain });
    const answer = await pc2.createAnswer();
    await pc2.setLocalDescription(answer);
    await pc1.setRemoteDescription({ type: 'answer', sdp: addSimulcastRecv(answer.sdp, offer.sdp, ['h', 'l']) });
    const ok = await connected(pc1, 8000);
    await sleep(5000);
    const layers = await videoRates(pc1, 3000);
    const params = tr.sender.getParameters().encodings.map((e) => ({ rid: e.rid, active: e.active, scale: e.scaleResolutionDownBy, maxBitrate: e.maxBitrate, maxFramerate: e.maxFramerate }));
    await log('simulcast_loopback', { mime, connected: ok, offer_simulcast: sdpLines(offer.sdp, /^a=simulcast/), params, layers });
  } catch (e) {
    await log('simulcast_loopback', { mime, error: err(e) });
  } finally {
    pc1.close();
    pc2.close();
  }
}

// ---------- 2. WHIP to MediaMTX: single layer, simulcast, two tracks ----------

async function whipVariant(name, track, mic) {
  let session = null;
  let low = null;
  try {
    session = await whipPublish(`spike-${name}`, (pc) => {
      const opts = { direction: 'sendonly' };
      if (name === 'simulcast') opts.sendEncodings = SIMULCAST;
      preferCodec(pc.addTransceiver(track, opts), 'video/H264');
      if (name === 'two-tracks') {
        low = track.clone();
        low.applyConstraints({ width: { max: Math.round((track.getSettings().width || 1920) / 2) }, frameRate: { max: 5 } })
          .catch((e) => log('two_tracks_constraints', { error: err(e) }));
        preferCodec(pc.addTransceiver(low, { direction: 'sendonly', sendEncodings: [{ maxBitrate: 300_000, maxFramerate: 5 }] }), 'video/H264');
      }
      if (mic) pc.addTransceiver(mic, { direction: 'sendonly' });
    });
    await sleep(4000);
    const layers = await videoRates(session.pc, 3000);
    let mtx = null;
    try { mtx = await invoke('mtx_api', { path: `/v3/paths/get/spike-${name}` }); } catch (e) { mtx = { error: err(e) }; }
    // What a viewer (the admin) gets back through WHEP.
    let viewer = null;
    if (session.ok) {
      let watch = null;
      try {
        watch = await whepRead(`spike-${name}`, ['video', 'audio']);
        await sleep(4000);
        const stats = await watch.pc.getStats();
        viewer = { status: watch.status, connected: watch.ok, inbound: [] };
        stats.forEach((s) => {
          if (s.type === 'inbound-rtp') viewer.inbound.push({ kind: s.kind, w: s.frameWidth, h: s.frameHeight, fps: s.framesPerSecond, bytes: s.bytesReceived, decoder: s.decoderImplementation });
        });
      } catch (e) {
        viewer = { error: err(e) };
      } finally {
        await close(watch);
      }
    }
    await log('whip', {
      variant: name, status: session.status, connected: session.ok,
      answer_video: sdpLines(session.answer, /^(m=video|a=(rid|simulcast|inactive|recvonly|sendonly|mid))/),
      low_settings: low ? low.getSettings() : null,
      layers, mediamtx: mtx && { tracks: mtx.tracks, ready: mtx.ready, source: mtx.source && mtx.source.type, bytesReceived: mtx.bytesReceived },
      viewer,
    });
  } catch (e) {
    await log('whip', { variant: name, error: err(e) });
  } finally {
    await close(session);
    if (low) low.stop();
  }
}

// ---------- 3. admin simulator (WHIP) + admin voice (WHEP) ----------

/** Speech-like bursts: 1 s on, 1 s off. `on(t)` says whether the admin "talks" at performance time t. */
function adminVoice() {
  const ctx = new AudioContext({ sampleRate: 48000 });
  const dest = ctx.createMediaStreamDestination();
  const gate = ctx.createGain();
  gate.gain.value = 0;
  gate.connect(dest);
  const syllables = ctx.createGain();
  syllables.gain.value = 0.5;
  const rate = ctx.createOscillator();
  rate.frequency.value = 5;
  const depth = ctx.createGain();
  depth.gain.value = 0.5;
  rate.connect(depth).connect(syllables.gain);
  rate.start();
  syllables.connect(gate);
  for (const f of [160, 420, 1150, 2400]) {
    const o = ctx.createOscillator();
    o.type = 'sawtooth';
    o.frequency.value = f;
    const vib = ctx.createOscillator();
    vib.frequency.value = 2 + Math.random() * 4;
    const vibDepth = ctx.createGain();
    vibDepth.gain.value = f * 0.2;
    vib.connect(vibDepth).connect(o.frequency);
    const g = ctx.createGain();
    g.gain.value = 0.06;
    o.connect(g).connect(syllables);
    o.start();
    vib.start();
  }
  const noise = ctx.createBuffer(1, 48000, 48000);
  const data = noise.getChannelData(0);
  for (let i = 0; i < data.length; i++) data[i] = Math.random() * 2 - 1;
  const src = ctx.createBufferSource();
  src.buffer = noise;
  src.loop = true;
  const band = ctx.createBiquadFilter();
  band.type = 'bandpass';
  band.frequency.value = 1500;
  band.Q.value = 0.7;
  const ng = ctx.createGain();
  ng.gain.value = 0.25;
  src.connect(band).connect(ng).connect(syllables);
  src.start();

  const ctxStart = ctx.currentTime + 0.5;
  const perfStart = performance.now() + 500;
  for (let k = 0; k < 150; k++) {
    gate.gain.setValueAtTime(1, ctxStart + 2 * k);
    gate.gain.setValueAtTime(0, ctxStart + 2 * k + 1);
  }
  ctx.resume();
  const phase = (t) => ((t - perfStart) / 1000) % 2;
  return {
    track: dest.stream.getAudioTracks()[0],
    // Margins of 300 ms around switches absorb network and playout delay.
    on: (t) => t > perfStart && phase(t) > 0.3 && phase(t) < 0.9,
    off: (t) => t > perfStart && phase(t) > 1.3 && phase(t) < 1.9,
    stop: () => ctx.close(),
  };
}

let admin = null;

async function startAdmin() {
  if (admin) return admin;
  const voice = adminVoice();
  let pub = null;
  try {
    pub = await whipPublish('admin', (pc) => pc.addTransceiver(voice.track, { direction: 'sendonly' }));
  } catch (e) {
    await log('whep_admin_voice', { publish_error: err(e) });
  }
  if (!pub || !pub.ok) {
    if (pub) await log('whep_admin_voice', { publish_status: pub.status, publish_connected: false });
    await close(pub);
    voice.stop();
    return null;
  }
  await sleep(800);
  const listen = await whepRead('admin', ['audio']);
  const player = new Audio();
  player.srcObject = listen.stream;
  player.volume = 1;
  let played = null;
  try { await player.play(); played = true; } catch (e) { played = err(e); }
  await sleep(3000);
  const stats = await listen.pc.getStats();
  let inbound = null;
  stats.forEach((s) => { if (s.type === 'inbound-rtp' && s.kind === 'audio') inbound = { bytes: s.bytesReceived, level: s.audioLevel, jitter: s.jitter, codec: s.codecId }; });
  await log('whep_admin_voice', {
    publish_status: pub.status, publish_connected: pub.ok,
    whep_status: listen.status, whep_connected: listen.ok, played, inbound,
    answer_audio: sdpLines(pub.answer, /^(m=audio|a=rtpmap:\d+ opus)/i),
  });
  admin = { voice, pub, listen, player };
  return admin;
}

async function stopAdmin() {
  if (!admin) return;
  admin.player.pause();
  await close(admin.listen);
  await close(admin.pub);
  admin.voice.stop();
  admin = null;
}

// ---------- 4. echo: does the admin's voice leak back through the player's mic? ----------

const db = (x) => (x > 0 ? 20 * Math.log10(x) : -120);
const mean = (xs) => (xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null);

async function echoTest(processing) {
  const a = await startAdmin();
  if (!a) {
    await log('echo', { processing, skipped: 'admin voice is not available' });
    return;
  }
  const mic = await captureMic(processing);
  if (!mic) return;
  const path = `echo-${processing ? 'aec' : 'raw'}`;
  let pub = null;
  let mon = null;
  try {
    pub = await whipPublish(path, (pc) => pc.addTransceiver(mic, { direction: 'sendonly' }));
    await sleep(800);
    mon = await whepRead(path, ['audio']);
    const sink = new Audio();
    sink.srcObject = mon.stream;
    sink.muted = true; // decoded for stats, never audible
    await sink.play().catch(() => {});
    status(`Тест эха (${processing ? 'с AEC' : 'без AEC'}): молчите 15 секунд`);
    const local = { on: [], off: [] };
    const remote = { on: [], off: [] };
    let aec = null;
    const t0 = performance.now();
    while (performance.now() - t0 < 15000) {
      await sleep(100);
      const t = performance.now();
      const which = a.voice.on(t) ? 'on' : a.voice.off(t) ? 'off' : null;
      const [ps, ms] = await Promise.all([pub.pc.getStats(), mon.pc.getStats()]);
      ps.forEach((s) => {
        if (s.type === 'media-source' && s.kind === 'audio') {
          if (which) local[which].push(s.audioLevel ?? 0);
          aec = { echoReturnLoss: s.echoReturnLoss, echoReturnLossEnhancement: s.echoReturnLossEnhancement };
        }
      });
      ms.forEach((s) => { if (s.type === 'inbound-rtp' && s.kind === 'audio' && which) remote[which].push(s.audioLevel ?? 0); });
    }
    const summary = (x) => ({
      on_db: Math.round(db(mean(x.on)) * 10) / 10,
      off_db: Math.round(db(mean(x.off)) * 10) / 10,
      leak_db: Math.round((db(mean(x.on)) - db(mean(x.off))) * 10) / 10,
      samples: [x.on.length, x.off.length],
    });
    await log('echo', { processing, mic: mic.label, local_after_processing: summary(local), at_admin_via_mediamtx: summary(remote), aec_stats: aec });
  } catch (e) {
    await log('echo', { processing, error: err(e) });
  } finally {
    await close(mon);
    await close(pub);
    mic.stop();
  }
}

// ---------- sequence ----------

async function environment() {
  const codecs = [...new Set(RTCRtpSender.getCapabilities('video').codecs.map((c) => c.mimeType))];
  const devices = (await navigator.mediaDevices.enumerateDevices()).map((d) => ({ kind: d.kind, label: d.label }));
  await log('environment', { user_agent: navigator.userAgent, secure_context: window.isSecureContext, video_codecs: codecs, devices });
}

async function startAll() {
  $('start').disabled = true;
  try {
    await environment();
    status('Выберите целый монитор в окне выбора');
    const track = await captureScreen();
    status('Микрофон…');
    const mic = await captureMic(true);
    await environment();
    if (track) {
      status('Simulcast внутри WebView2 (H.264, затем VP8)…');
      await simulcastLoopback(track, 'video/H264');
      await simulcastLoopback(track, 'video/VP8');
      // 'two-tracks' (a second, downscaled copy as its own track) was refused by
      // MediaMTX 1.22.1: "only a single video and a single audio track are supported".
      for (const variant of ['single', 'simulcast']) {
        status(`WHIP в MediaMTX: ${variant}…`);
        await whipVariant(variant, track, mic);
      }
    }
    if (mic) mic.stop();
    status('Голос админа (WHEP)…');
    await startAdmin();
    await echoTest(true);
    await echoTest(false);
    await stopAdmin();
    await log('done', {});
    status('Готово. Можно закрыть окно (проверка удаления папки WebView2).');
  } catch (e) {
    await log('sequence_error', { error: err(e) });
    status(`Ошибка: ${err(e)}`);
  } finally {
    $('start').disabled = false;
  }
}

$('start').addEventListener('click', startAll);
$('screenAgain').addEventListener('click', captureScreen);
$('echo').addEventListener('click', async () => { await echoTest(true); await echoTest(false); await stopAdmin(); });
log('page_loaded', { href: location.href });
