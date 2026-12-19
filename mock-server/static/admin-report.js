'use strict';
// The report as an admin panel could show it to an inexperienced admin: a
// summary that counts (never a verdict, PROTOCOL §7), findings grouped by
// severity with the rule's advice (D43), evidence read from the report itself,
// and checks with their limitations in plain words. Every string from the
// report goes in with textContent: it comes from the client.

const SEVERITY = ['critical', 'high', 'medium', 'low', 'info'];
const GROUPS = [
  { key: 'serious', severities: ['critical', 'high'], open: true },
  { key: 'check', severities: ['medium'], open: true },
  { key: 'info', severities: ['low', 'info'], open: false },
];
const MAX_EVIDENCE_SHOWN = 8;
// Same folders as the built-in rules about user folders.
const USER_FOLDER = /\\(users\\[^\\]+\\(appdata|downloads|desktop)|windows\\temp)(\\|$)/i;

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function str(value) {
  return typeof value === 'string' ? value : value === undefined || value === null ? '' : String(value);
}

function when(iso) {
  const date = new Date(str(iso));
  return Number.isNaN(date.getTime()) ? str(iso) : date.toLocaleString(lang);
}

/** `inventory.drivers[3]` → the value in the report, or undefined. */
function resolve(report, ref) {
  let value = report;
  for (const part of str(ref).split('.')) {
    const m = /^([a-z0-9_]+)((?:\[\d+\])*)$/i.exec(part);
    if (!m) return undefined;
    value = value?.[m[1]];
    for (const index of m[2].match(/\d+/g) || []) value = value?.[Number(index)];
  }
  return value;
}

function signatureText(signature) {
  const status = str(signature?.status);
  if (status === 'valid') return signature.signer ? t('sig_valid', { signer: signature.signer }) : t('sig_valid_unknown');
  if (status === 'unsigned') return t('sig_unsigned');
  if (status === 'invalid') return t('sig_invalid');
  return t('sig_unknown');
}

function signatureClass(signature) {
  const status = str(signature?.status);
  return status === 'valid' ? 'ok' : status === 'unsigned' || status === 'invalid' ? 'bad' : 'muted';
}

/** One piece of evidence: what it is, in a few lines, plus the raw data on demand. */
function evidenceItem(report, evidence) {
  const ref = str(evidence.ref);
  const fact = resolve(report, ref);
  const item = el('li', null, 'evidence');
  const lines = [];
  const line = (text, className) => lines.push(el('div', text, className));

  if (/^inventory\.processes\[\d+\]$/.test(ref) && fact) {
    line(str(fact.name), 'strong');
    if (fact.image?.path) line(fact.image.path, 'mono');
    if (fact.image) line(signatureText(fact.image.signature), signatureClass(fact.image.signature));
    if (fact.started_at) line(t('started', { time: when(fact.started_at) }), 'muted');
    if (fact.is_client) line(t('client_self'), 'ok');
  } else if (/^inventory\.drivers\[\d+\]$/.test(ref) && fact) {
    line(str(fact.name), 'strong');
    if (fact.image?.path) line(fact.image.path, 'mono');
    const state = [fact.loaded ? t('drv_loaded') : t('drv_not_loaded')];
    if (fact.file_missing) state.push(t('drv_missing'));
    line(state.join(' · '), 'muted');
    if (fact.image && !fact.file_missing) line(signatureText(fact.image.signature), signatureClass(fact.image.signature));
  } else if (ref === 'inventory.defender' && fact) {
    line(t('def_exclusions'));
    const list = el('ul', null, 'plain');
    (Array.isArray(fact.path_exclusions) ? fact.path_exclusions : []).forEach((path) => {
      const row = el('li', str(path), 'mono');
      if (USER_FOLDER.test(str(path))) row.append(el('span', ` — ${t('def_user')}`, 'warn'));
      list.append(row);
    });
    lines.push(list);
  } else if (/^checks\[\d+\]$/.test(ref) && fact) {
    line(checkName(fact.id), 'strong');
    (fact.limitations || []).forEach((code) => line(limitationText(code)));
  } else if (fact && typeof fact === 'object' && typeof fact.path === 'string' && 'signature' in fact) {
    line(fact.path, 'mono');
    line(signatureText(fact.signature), signatureClass(fact.signature));
  } else if (fact && typeof fact === 'object' && 'event_id' in fact) {
    line(`${when(fact.time)} · ${str(fact.channel)} · ${str(fact.event_id)}`, 'muted');
    line(str(fact.summary));
  } else {
    line(str(evidence.summary));
  }
  item.append(...lines);

  if (fact !== undefined) {
    const raw = el('details', null, 'raw');
    raw.append(el('summary', `${t('show_data')} · ${ref}`));
    raw.append(el('pre', JSON.stringify(fact, null, 2).slice(0, 4000)));
    item.append(raw);
  }
  return item;
}

function chip(text, className, title) {
  const node = el('span', text, `chip ${className}`);
  if (title) node.title = title;
  return node;
}

function findingCard(report, finding) {
  const severity = SEVERITY.includes(finding.severity) ? finding.severity : 'info';
  const card = el('article', null, `finding sev-${severity}`);

  const head = el('div', null, 'finding-head');
  head.append(
    chip(t(`sev_${severity}`), `sev sev-${severity}`, t(`sev_hint_${severity}`)),
    chip(t(`conf_${str(finding.confidence)}`), 'plain', t('legend_confidence')),
    chip(t(`class_${str(finding.evidence_class)}`), 'plain', t(`class_hint_${str(finding.evidence_class)}`)),
  );
  card.append(head, el('h3', str(finding.title)));

  card.append(el('div', t('what_is'), 'label'), el('p', str(finding.explanation)));

  const advice = el('div', null, 'advice');
  advice.append(el('div', t('what_to_do'), 'label'));
  advice.append(el('p', str(finding.advice) || t(`advice_${str(finding.evidence_class)}`)));
  card.append(advice);

  const evidence = Array.isArray(finding.evidence) ? finding.evidence : [];
  if (evidence.length) {
    card.append(el('div', `${t('evidence')} (${evidence.length})`, 'label'));
    const list = el('ul', null, 'plain');
    evidence.slice(0, MAX_EVIDENCE_SHOWN).forEach((e) => list.append(evidenceItem(report, e)));
    if (evidence.length > MAX_EVIDENCE_SHOWN) {
      list.append(el('li', t('more_evidence', { n: evidence.length - MAX_EVIDENCE_SHOWN }), 'muted'));
    }
    card.append(list);
  }

  const source = finding.source === 'backend' ? t('source_backend') : t('source_builtin');
  card.append(el('div', `${source} · ${str(finding.rule_id)} v${str(finding.rule_version)}`, 'muted small'));
  return card;
}

function checkName(id) {
  const key = `check_${str(id).replace(/\./g, '_')}`;
  const name = t(key);
  return name === key ? str(id) : name;
}

function summary(findings, checks) {
  const count = (list) => findings.filter((f) => list.includes(f.severity)).length;
  const serious = count(['critical', 'high']);
  const check = count(['medium']);
  const info = count(['low', 'info']);
  const incomplete = checks.filter((c) => c.status !== 'completed').length;
  const rules = checks.find((c) => c.id === 'rules');

  let tone = 'clean';
  let text = t('sum_clean');
  if (rules && rules.status === 'failed') {
    tone = 'check';
    text = t('sum_rules_failed');
  } else if (serious) {
    tone = 'serious';
    text = t('sum_serious');
  } else if (check) {
    tone = 'check';
    text = t('sum_check');
  }

  const box = el('div', null, `summary tone-${tone}`);
  box.append(el('p', text, 'summary-text'));
  const counts = el('div', null, 'counts');
  counts.append(
    chip(t('count_serious', { n: serious }), serious ? 'sev sev-high' : 'plain'),
    chip(t('count_check', { n: check }), check ? 'sev sev-medium' : 'plain'),
    chip(t('count_info', { n: info }), 'plain'),
    chip(t('count_incomplete', { n: incomplete }), incomplete ? 'warn-chip' : 'plain'),
  );
  box.append(counts, el('p', t('sum_note'), 'muted small'));
  return box;
}

function legend() {
  const box = el('details', null, 'legend');
  box.append(el('summary', t('legend_h')));
  box.append(el('p', t('legend_severity')));
  const severities = el('ul', null, 'plain');
  SEVERITY.forEach((s) => {
    const row = el('li');
    row.append(chip(t(`sev_${s}`), `sev sev-${s}`), document.createTextNode(` ${t(`sev_hint_${s}`)}`));
    severities.append(row);
  });
  box.append(severities, el('p', t('legend_confidence')), el('p', t('legend_class')));
  const classes = el('ul', null, 'plain');
  ['observable', 'indicator', 'heuristic'].forEach((c) => {
    const row = el('li');
    row.append(chip(t(`class_${c}`), 'plain'), document.createTextNode(` ${t(`class_hint_${c}`)}`));
    classes.append(row);
  });
  box.append(classes, el('p', t('legend_checks')));
  return box;
}

function checksTable(checks) {
  const table = el('table');
  const head = el('tr');
  [t('col_check'), t('col_status'), t('col_notes')].forEach((h) => head.append(el('th', h)));
  table.append(head);
  checks.forEach((c) => {
    const row = el('tr');
    const name = el('td');
    name.append(el('div', checkName(c.id)), el('div', str(c.id), 'muted small mono'));
    const status = str(c.status);
    const notes = el('td');
    if (status !== 'completed') notes.append(el('div', t(`status_hint_${status}`), 'warn'));
    (c.limitations || []).forEach((code) => {
      const note = el('div', limitationText(code));
      note.title = str(code);
      notes.append(note);
    });
    (c.errors || []).forEach((e) => notes.append(el('div', str(e.message), 'muted small')));
    row.append(name, el('td', t(`status_${status}`), `status-${status}`), notes);
    table.append(row);
  });
  return table;
}

/** Replaces the children of `box` with the report. */
function renderReport(box, report) {
  const findings = (Array.isArray(report.findings) ? report.findings : [])
    .slice()
    .sort((a, b) => SEVERITY.indexOf(a.severity) - SEVERITY.indexOf(b.severity));
  const checks = Array.isArray(report.checks) ? report.checks : [];
  box.className = '';
  box.replaceChildren(summary(findings, checks), legend());

  GROUPS.forEach((group) => {
    const list = findings.filter((f) => group.severities.includes(f.severity));
    if (!list.length) return;
    const section = el('details', null, `group group-${group.key}`);
    section.open = group.open;
    section.append(el('summary', `${t(`group_${group.key}`)} (${list.length})`));
    list.forEach((f) => section.append(findingCard(report, f)));
    box.append(section);
  });

  const checksBox = el('details', null, 'group');
  checksBox.open = checks.some((c) => c.status !== 'completed');
  checksBox.append(el('summary', `${t('checks_h')} (${checks.length})`), checksTable(checks));
  box.append(checksBox);
}
