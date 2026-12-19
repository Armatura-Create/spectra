import { useEffect, useMemo, useState, type ReactNode } from 'react';

import { useI18n } from '../i18n';
import type { ProbeDef, SentView } from '../types';

type Obj = Record<string, unknown>;
const isObj = (v: unknown): v is Obj => typeof v === 'object' && v !== null && !Array.isArray(v);
const obj = (v: unknown): Obj => (isObj(v) ? v : {});
const list = (v: unknown): Obj[] => (Array.isArray(v) ? v.filter(isObj) : []);
const text = (v: unknown): string =>
  typeof v === 'string' ? v : typeof v === 'number' || typeof v === 'boolean' ? String(v) : '';

const PAGE = 200;

/** Rows in pages of 200: the report can hold thousands of entries. */
function Table({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  const { t } = useI18n();
  const [shown, setShown] = useState(PAGE);
  if (rows.length === 0) return <p className="more faint">{t('sent.empty')}</p>;
  return (
    <>
      <table className="table">
        <thead>
          <tr>{head.map((h) => <th key={h}>{h}</th>)}</tr>
        </thead>
        <tbody>
          {rows.slice(0, shown).map((cells, i) => (
            <tr key={i}>{cells.map((cell, j) => <td key={j}>{cell}</td>)}</tr>
          ))}
        </tbody>
      </table>
      {rows.length > shown && (
        <div className="more">
          <button type="button" className="btn btn-quiet btn-small" onClick={() => setShown(shown + PAGE)}>
            {t('sent.more', { count: Math.min(PAGE, rows.length - shown) })}
          </button>
        </div>
      )}
    </>
  );
}

const Path = ({ value }: { value: unknown }) => <span className="mono wrap-any">{text(value)}</span>;

type Section =
  | 'checks'
  | 'findings'
  | 'system'
  | 'processes'
  | 'drivers'
  | 'history'
  | 'logs'
  | 'game'
  | 'devices'
  | 'probes'
  | 'json';

function useSections(report: Obj) {
  const inventory = obj(report.inventory);
  const cs2 = obj(inventory.cs2);
  const counts: Record<Exclude<Section, 'json'>, number | null> = {
    checks: list(report.checks).length,
    findings: list(report.findings).length,
    system: null,
    processes: list(inventory.processes).length,
    drivers: list(inventory.drivers).length,
    history: list(inventory.prefetch).length + list(inventory.bam).length + list(inventory.pca).length,
    logs: list(inventory.eventlog).length + list(inventory.usn).length,
    game: list(cs2.files).length + list(cs2.configs).length + list(cs2.demos).length,
    devices: list(inventory.devices).length,
    probes: list(inventory.probes).length,
  };
  return counts;
}

function SectionView({ section, view }: { section: Section; view: SentView }) {
  const { t } = useI18n();
  const report = view.report;
  const inventory = obj(report.inventory);
  const sig = (meta: unknown) => {
    const status = text(obj(obj(meta).signature).status);
    return status ? t(`sig.${status}`) : '';
  };

  switch (section) {
    case 'checks':
      return (
        <Table
          head={[t('col.check'), t('col.status'), t('col.notes')]}
          rows={list(report.checks).map((c) => [
            <>
              {t(`check.${text(c.id)}`)}
              <br />
              <span className="sub mono">{text(c.id)}</span>
            </>,
            t(`status.${text(c.status)}`),
            <span className="sub">
              {[...list(c.errors).map((e) => text(e.message)), ...(Array.isArray(c.limitations) ? c.limitations.map(text) : [])].join(' · ')}
            </span>,
          ])}
        />
      );
    case 'findings': {
      const findings = list(report.findings);
      if (findings.length === 0) return <p className="more faint">{t('sent.empty')}</p>;
      return (
        <div>
          {findings.map((f, i) => (
            <article key={i} className="finding">
              <strong>{text(f.title)}</strong>
              <span className="muted">{text(f.explanation)}</span>
              <span className="sub">
                {t('finding.evidence')}: {list(f.evidence).map((e) => text(e.summary)).join(', ')}
              </span>
            </article>
          ))}
        </div>
      );
    }
    case 'system': {
      const env = obj(report.environment);
      const os = obj(env.os);
      const steam = obj(obj(report.identity_binding).steam);
      const mode = text(obj(env.elevation).mode) || 'unknown';
      const rows: ReactNode[][] = [
        [t('system.windows'), `${text(os.product)} ${text(os.display_version)} (${text(os.build)}.${text(os.ubr)})`],
        [t('system.boot'), text(os.boot_time)],
        [t('system.elevation'), t(`system.elevation.${mode}`)],
        [t('system.monitors'), text(obj(env.displays).count)],
        [t('system.steam_active'), <Path value={steam.active_steamid64} />],
        [t('system.steam_known'), <Path value={list(steam.known_accounts).map((a) => text(a.steamid64)).join(', ')} />],
      ];
      return <Table head={[t('col.item'), t('col.value')]} rows={rows} />;
    }
    case 'processes':
      return (
        <Table
          head={[t('col.name'), t('col.path'), t('col.signature')]}
          rows={list(inventory.processes).map((p) => [
            <>
              {text(p.name)} <span className="sub">{text(p.pid)}</span>
            </>,
            <Path value={obj(p.image).path} />,
            sig(p.image),
          ])}
        />
      );
    case 'drivers':
      return (
        <Table
          head={[t('col.name'), t('col.path'), t('col.signature')]}
          rows={list(inventory.drivers).map((d) => [
            <>
              {text(d.name)}
              {d.loaded === true && <span className="sub"> · loaded</span>}
            </>,
            <Path value={obj(d.image).path} />,
            sig(d.image),
          ])}
        />
      );
    case 'history':
      return (
        <Table
          head={[t('col.item'), t('col.time')]}
          rows={[
            ...list(inventory.prefetch).map((p) => [
              <Path value={`Prefetch · ${text(p.executable)}`} />,
              Array.isArray(p.last_runs) ? text(p.last_runs[0]) : '',
            ]),
            ...list(inventory.bam).map((b) => [<Path value={b.path} />, text(b.last_executed)]),
            ...list(inventory.pca).map((p) => [<Path value={p.path} />, text(p.last_run)]),
          ]}
        />
      );
    case 'logs':
      return (
        <Table
          head={[t('col.time'), t('col.event')]}
          rows={[
            ...list(inventory.eventlog).map((e) => [text(e.time), `${text(e.channel)} ${text(e.event_id)}: ${text(e.summary)}`]),
            ...list(inventory.usn).map((u) => [
              text(u.timestamp),
              <>
                <Path value={u.path} />
                <br />
                <span className="sub">{Array.isArray(u.reasons) ? u.reasons.map(text).join(', ') : ''}</span>
              </>,
            ]),
          ]}
        />
      );
    case 'game': {
      const cs2 = obj(inventory.cs2);
      const rows: ReactNode[][] = [
        ...list(cs2.files).map((f) => [<Path value={f.path} />, sig(f)]),
        ...list(cs2.configs).map((c) => [
          <details>
            <summary className="mono wrap-any">{text(c.path)}</summary>
            <pre className="json">{text(c.content)}</pre>
          </details>,
          `${text(c.size)} B`,
        ]),
        ...list(cs2.demos).map((d) => [<Path value={d.name} />, `${text(d.size)} B`]),
        ...list(obj(cs2.trusted_launch).modules).map((m) => [<Path value={m.path} />, text(m.last_seen)]),
      ];
      return <Table head={[t('col.item'), t('col.value')]} rows={rows} />;
    }
    case 'devices':
      return (
        <Table
          head={[t('col.name'), t('col.item')]}
          rows={list(inventory.devices).map((d) => [
            <>
              {text(d.description)}
              <br />
              <span className="sub">{`${text(d.class)} ${text(d.vendor_id)}:${text(d.product_id)}`}</span>
            </>,
            <Path value={d.instance_id} />,
          ])}
        />
      );
    case 'probes':
      return <ProbeTable results={list(inventory.probes)} probes={view.probes} />;
    case 'json':
      return <pre className="json">{JSON.stringify(report, null, 2)}</pre>;
  }
}

/** Every probe with its path and what was asked, and the answer (D25). */
function ProbeTable({ results, probes }: { results: Obj[]; probes: ProbeDef[] }) {
  const { t } = useI18n();
  const byId = new Map(probes.map((p) => [p.id, p]));
  const answer = (r: Obj): { label: string; warn: boolean } => {
    const error = text(r.error);
    if (error && error !== 'value_truncated') {
      const known = ['device_name', 'network_path', 'variable_unresolved', 'not_run_time_budget'];
      return {
        label: known.includes(error) ? t(`probe.error.${error}`) : t('probe.error.other', { code: error }),
        warn: true,
      };
    }
    if (r.exists === true) {
      const status = text(obj(obj(r.file).signature).status);
      const value = text(obj(r.registry).value);
      const extra = value || (status && status !== 'not_checked' ? `${t('col.signature').toLowerCase()} ${t(`sig.${status}`)}` : '');
      return { label: extra ? `${t('probe.found')} · ${extra}` : t('probe.found'), warn: false };
    }
    return { label: r.exists === false ? t('probe.missing') : t('probe.unknown'), warn: false };
  };
  return (
    <Table
      head={[t('col.probe'), t('col.answer')]}
      rows={results.map((r) => {
        const probe = byId.get(text(r.probe_id));
        const a = answer(r);
        return [
          <>
            <span className="mono wrap-any">
              {probe ? `${probe.path}${probe.value_name !== undefined ? ` · ${probe.value_name}` : ''}` : text(r.probe_id)}
            </span>
            <br />
            <span className="sub">
              {probe
                ? `${t(`probe.kind.${probe.kind}`)}: ${probe.collect.map((c) => t(`probe.asked.${c}`)).join(', ')}`
                : ''}
            </span>
          </>,
          <span className={a.warn ? 'answer-warn' : undefined}>{a.label}</span>,
        ];
      })}
    />
  );
}

const ORDER: Section[] = ['checks', 'findings', 'system', 'processes', 'drivers', 'history', 'logs', 'game', 'devices', 'probes'];

/** "Report sent · waiting for the admin" and "What was sent" (D10, FR-12). */
export function Sent({
  load,
  top,
  adminPresent = false,
  live = false,
}: {
  load: () => Promise<SentView | null>;
  /** Setup, live banners, the in-game code: above everything else. */
  top?: ReactNode;
  adminPresent?: boolean;
  /** The session streams the screen: the lead says so. */
  live?: boolean;
}) {
  const { t } = useI18n();
  const [view, setView] = useState<SentView | null>(null);
  const [section, setSection] = useState<Section>('probes');
  useEffect(() => {
    let live = true;
    void load().then((v) => {
      if (live) setView(v);
    });
    return () => {
      live = false;
    };
  }, [load]);
  const counts = useSections(view?.report ?? {});
  const sections = useMemo(
    () => ORDER.filter((s) => s !== 'probes' || (view?.probes.length ?? 0) > 0 || counts.probes),
    [view, counts.probes],
  );

  return (
    <main className="session-main" style={{ padding: '22px 28px', gap: 18 }}>
      {top}
      <div style={{ display: 'flex', flexDirection: 'column', gap: 6 }}>
        <h1 className="h1" style={{ fontSize: 24 }}>{adminPresent ? t('sent.title_admin') : t('sent.title')}</h1>
        <p className="lead" style={{ fontSize: 14 }}>{live ? t('sent.lead_live') : t('sent.lead')}</p>
      </div>
      <section className="card explorer" aria-labelledby="sent-what">
        <div className="explorer-head">
          <h2 id="sent-what" className="h2">{t('sent.what')}</h2>
          <span className="faint" style={{ fontSize: 13 }}>{t('sent.what_note')}</span>
        </div>
        {!view ? (
          <p className="more faint" role="status">{t('sent.loading')}</p>
        ) : (
          <div className="explorer-body">
            <nav className="sections" aria-label={t('sent.sections')}>
              {sections.map((s) => (
                <button
                  key={s}
                  type="button"
                  aria-current={section === s ? 'page' : undefined}
                  onClick={() => setSection(s)}
                >
                  {t(`section.${s}`)}
                  {counts[s as Exclude<Section, 'json'>] !== null && (
                    <span className="count">{counts[s as Exclude<Section, 'json'>]}</span>
                  )}
                </button>
              ))}
              <button
                type="button"
                aria-current={section === 'json' ? 'page' : undefined}
                onClick={() => setSection('json')}
                style={{ marginTop: 6, color: 'var(--accent)', fontSize: 13 }}
              >
                {t('section.json')}
              </button>
            </nav>
            <div className="section-view">
              <SectionView section={section} view={view} />
            </div>
          </div>
        )}
      </section>
    </main>
  );
}
