import { useApiQuery } from '../../api/hooks';
import type { Agent, DashboardOverview, ListResponse } from '../../api/types';
import { asItems } from '../../api/client';
import { useAuth } from '../../auth/AuthContext';
import { OsBadge } from '../../components/badges';
import { BarList, type BarListItem } from '../../components/charts';
import { formatDateTime, formatRelative } from '../../lib/format';
import { Badge } from '../../components/ui';
import { buildHostRows, buildRuleRows, duplicateNote, stateWord } from './topRows';
import { t, tid, tn } from '../../i18n';

export function TopHosts({ hosts }: { hosts: DashboardOverview['top_hosts'] }) {
  const { can } = useAuth();
  // one request for the whole list (never one per row); only to tell rows of the same host name apart
  const agents = useApiQuery<ListResponse<Agent>>(can('agents:read') && hosts.length > 0 ? '/agents' : null, { limit: 500 }, { staleTime: 60_000 });
  const rows = buildHostRows(hosts, agents.data ? asItems(agents.data) : null);
  const note = duplicateNote(rows);
  const items: BarListItem[] = rows.map((r) => {
    const word = stateWord(r);
    return {
      key: r.agentId,
      label: (
        <>
          {r.host}
          {r.ambiguous ? (
            <span className="faint ov-row-note">
              {' · '}
              {[r.agentName ? t('agent {name}', { name: r.agentName }) : t('agent'), r.enrolledAt ? t('enrolled {time}', { time: formatRelative(r.enrolledAt) }) : ''].filter(Boolean).join(', ')}
            </span>
          ) : null}
        </>
      ),
      title: [
        r.host,
        r.agentName ? t('agent {name}', { name: r.agentName }) : '',
        r.state !== 'unknown' ? t('status {state}', { state: tid(`agent.${r.state}`, r.state) }) : '',
        r.enrolledAt ? t('enrolled {time}', { time: formatDateTime(r.enrolledAt) }) : '',
        t('id {id}', { id: r.agentId }),
      ]
        .filter(Boolean)
        .join(' · '),
      value: r.events,
      href: `/agents/${r.agentId}`,
      extra: (
        <>
          <OsBadge os={r.os} />
          {word ? <Badge tone={r.state === 'active' ? 'warn' : 'muted'}>{word}</Badge> : null}
          {r.incidents ? <span className="badge badge-bad">{tn(r.incidents, '{n} inc.', '{n} inc.')}</span> : null}
        </>
      ),
    };
  });
  return (
    <>
      <BarList empty={t('No host activity in this time range.')} items={items} />
      {note ? <p className="muted small ov-note">{note} {t('Revoked and disabled agents keep the events they sent.')}</p> : null}
    </>
  );
}

export function TopRules({ rules }: { rules: DashboardOverview['top_rules'] }) {
  const rows = buildRuleRows(rules);
  return (
    <BarList
      empty={t('No detections in this time range.')}
      items={rows.map((r) => ({
        key: r.ruleId,
        label: r.ambiguous ? (
          <>
            {r.name} <span className="faint mono ov-row-note">{r.ruleId}</span>
          </>
        ) : (
          r.name
        ),
        title: r.ruleId,
        value: r.count,
        href: `/rules/${encodeURIComponent(r.ruleId)}`,
      }))}
    />
  );
}
