'use strict';
// Test admin page of the mock backend: what a community's admin panel would do.
// WHIP/WHEP go through the mock (/mock/media/*) to a local MediaMTX.
// Texts: admin-i18n.js; the report: admin-report.js.

const $ = (id) => document.getElementById(id);
const params = new URLSearchParams(location.search);
let code = params.get('code') || '';
let sessionId = null;
let watch = null;
let talk = null;
let mic = null;
let joined = false;
const resources = [];
let lastSession = null;

function log(text) {
  const box = $('log');
  box.textContent = `${new Date().toLocaleTimeString()}  ${text}\n${box.textContent}`;
}

async function api(path, options) {
  const res = await fetch(path, options);
  if (!res.ok) throw new Error(`${res.status} ${await res.text()}`);
  return res;
}

async function sendEvent(event, data = {}) {
  if (!code) {
    log('enter a session code first');
    return false;
  }
  try {
    await api(`/mock/sessions/${encodeURIComponent(code)}/events`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ event, data }),
    });
    log(`sent ${event} ${JSON.stringify(data)}`);
    return true;
  } catch (e) {
    log(`${event} failed: ${e.message}`);
    return false;
  }
}

// --- report ---

let shownReport = null;
let report = null;

async function showReport(reportId) {
  if (!reportId || reportId === shownReport) return;
  try {
    report = await (await api(`/mock/sessions/${encodeURIComponent(code)}/report`)).json();
    shownReport = reportId;
    renderReport($('report'), report);
  } catch (e) {
    $('report').textContent = `report: ${e.message}`;
  }
}

function drawReport() {
  if (report) renderReport($('report'), report);
  else $('report').textContent = t('report_none');
}

// --- chat: the mock keeps the player's messages in order, without times, so a
// line's time is when this page first saw it. Text only (it comes from the client). ---

let playerSeen = 0;
const chatLines = [];

function drawChat() {
  const box = $('chat-log');
  if (!chatLines.length) {
    box.className = 'muted';
    box.textContent = t('chat_none');
    return;
  }
  box.className = '';
  box.replaceChildren(
    ...chatLines.map(({ who, time, text }) => {
      const line = document.createElement('div');
      const label = document.createElement('span');
      label.className = `who who-${who}`;
      label.textContent = `${time} ${t(`who_${who}`)}`;
      line.append(label, document.createTextNode(text));
      return line;
    }),
  );
  box.scrollTop = box.scrollHeight;
}

function addChat(who, text) {
  chatLines.push({ who, time: new Date().toLocaleTimeString(), text: String(text) });
  drawChat();
}

function resetSession() {
  playerSeen = 0;
  chatLines.length = 0;
  shownReport = null;
  report = null;
  lastSession = null;
  drawChat();
  drawReport();
}

// --- session state ---

function drawSession() {
  const s = lastSession;
  if (!s) return;
  $('session').textContent = s.claimed_session_id
    ? [t('session', { id: s.claimed_session_id }), s.ended ? t('ended', { reason: s.ended }) : '']
        .filter(Boolean)
        .join(' · ')
    : t('not_claimed');
}

async function refresh() {
  if (!code) return;
  try {
    const s = await (await api(`/mock/sessions/${encodeURIComponent(code)}`)).json();
    lastSession = s;
    showReport(s.report_id);
    const chats = s.chats || [];
    for (; playerSeen < chats.length; playerSeen++) addChat('player', chats[playerSeen]);
    sessionId = s.claimed_session_id;
    drawSession();
    $('state').textContent = JSON.stringify({ last_state: s.last_state, report_id: s.report_id }, null, 2);
  } catch (e) {
    $('session').textContent = e.message;
  }
}

// --- media ---

function iceComplete(pc) {
  if (pc.iceGatheringState === 'complete') return Promise.resolve();
  return new Promise((resolve) => {
    pc.addEventListener('icegatheringstatechange', () => pc.iceGatheringState === 'complete' && resolve());
    setTimeout(resolve, 3000);
  });
}

async function negotiate(pc, kind, path) {
  await pc.setLocalDescription(await pc.createOffer());
  await iceComplete(pc);
  const res = await api(`/mock/media/${kind}/${encodeURIComponent(path)}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/sdp' },
    body: pc.localDescription.sdp,
  });
  const location = res.headers.get('Location');
  if (location) resources.push(location);
  await pc.setRemoteDescription({ type: 'answer', sdp: await res.text() });
}

function showLevel(stream) {
  const ctx = new AudioContext();
  const analyser = ctx.createAnalyser();
  analyser.fftSize = 512;
  ctx.createMediaStreamSource(stream).connect(analyser);
  const data = new Float32Array(analyser.fftSize);
  const tick = () => {
    if (!mic) {
      ctx.close();
      return;
    }
    analyser.getFloatTimeDomainData(data);
    let sum = 0;
    for (const v of data) sum += v * v;
    $('level').value = Math.min(1, Math.sqrt(sum / data.length) * 4);
    requestAnimationFrame(tick);
  };
  tick();
}

async function startTalking() {
  try {
    mic = await navigator.mediaDevices.getUserMedia({
      audio: { echoCancellation: true, noiseSuppression: true, autoGainControl: true },
    });
    mic.getAudioTracks().forEach((track) => (track.enabled = !$('mute').checked));
    showLevel(mic);
    talk = new RTCPeerConnection();
    talk.addTransceiver(mic.getAudioTracks()[0], { direction: 'sendonly' });
    await negotiate(talk, 'whip', `${sessionId}-admin`);
    log('publishing my microphone');
  } catch (e) {
    log(`microphone: ${e.message}`);
  }
}

/** The player's stream may not exist yet: retry while joined. */
async function startWatching() {
  for (let attempt = 0; joined && attempt < 40; attempt++) {
    try {
      watch = new RTCPeerConnection();
      watch.addTransceiver('video', { direction: 'recvonly' });
      watch.addTransceiver('audio', { direction: 'recvonly' });
      const stream = new MediaStream();
      watch.ontrack = (e) => {
        stream.addTrack(e.track);
        $('screen').srcObject = stream;
      };
      watch.onconnectionstatechange = () => {
        $('media').textContent = t('watching', { state: watch ? watch.connectionState : 'closed' });
      };
      await negotiate(watch, 'whep', sessionId);
      log('watching the player');
      return;
    } catch (e) {
      if (watch) watch.close();
      watch = null;
      $('media').textContent = `${t('waiting_stream')} (${e.message.split('\n')[0]})`;
      await new Promise((r) => setTimeout(r, 3000));
    }
  }
}

async function join() {
  if (!sessionId) await refresh();
  if (!sessionId) return log('the session is not claimed yet');
  await leave(true);
  joined = true;
  await startTalking();
  await sendEvent('admin_joined', { display_name: 'Mock Admin' });
  await startWatching();
}

async function leave(quiet) {
  joined = false;
  for (const pc of [watch, talk]) if (pc) pc.close();
  watch = null;
  talk = null;
  if (mic) mic.getTracks().forEach((track) => track.stop());
  mic = null;
  for (const r of resources.splice(0)) fetch(r, { method: 'DELETE' }).catch(() => {});
  $('screen').srcObject = null;
  if (!quiet) await sendEvent('admin_left');
}

// --- controls ---

function setUrl() {
  const query = new URLSearchParams({ code, lang });
  history.replaceState(null, '', `?${query}`);
}

function setLanguage(next) {
  lang = next;
  setUrl();
  applyStaticText();
  drawSession();
  drawChat();
  drawReport();
}

async function sendChat() {
  const text = $('chat').value.trim();
  if (!text) return;
  $('chat').value = '';
  if (await sendEvent('chat_message', { id: `m${Date.now()}`, text, sent_at: new Date().toISOString() })) {
    addChat('admin', text);
  }
}

document.querySelectorAll('[data-lang]').forEach((b) => {
  b.onclick = () => setLanguage(b.dataset.lang);
});
$('code').value = code;
$('load').onclick = () => {
  code = $('code').value.trim();
  setUrl();
  resetSession();
  refresh();
};
$('join').onclick = join;
$('leave').onclick = () => leave(false);
$('mute').onchange = () => {
  if (mic) mic.getAudioTracks().forEach((track) => (track.enabled = !$('mute').checked));
};
$('switch').onclick = () => {
  const n = parseInt($('target').value, 10);
  sendEvent('request_monitor_switch', Number.isFinite(n) && n >= 1 ? { target_index: n - 1 } : {});
};
$('rec-on').onclick = () => sendEvent('recording_started');
$('rec-off').onclick = () => sendEvent('recording_stopped');
$('expiring').onclick = () => sendEvent('session_expiring', { seconds_left: 300 });
$('issue').onclick = () => sendEvent('challenge_issued', { code: $('challenge').value.trim() });
document.querySelectorAll('[data-identity]').forEach((b) => {
  b.onclick = () => sendEvent('identity_result', { status: b.dataset.identity });
});
$('send').onclick = sendChat;
$('chat').onkeydown = (e) => {
  if (e.key === 'Enter') sendChat();
};
$('end').onclick = async () => {
  await sendEvent('session_ended', { reason: 'admin' });
  await leave(true);
};

applyStaticText();
drawChat();
drawReport();
refresh();
setInterval(refresh, 2000);
