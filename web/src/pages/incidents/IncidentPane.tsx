// The incident, compact, for the docked pane of the incident list: where it stands (the lifecycle with what
// to do next), one sentence about it, the key facts and the main actions. Everything else is one click away
// on the full page.

import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { ArrowUpRight, BellOff, CheckCircle2, ExternalLink } from 'lucide-react';
import { useApiQuery } from '../../api/hooks';
import type { Incident } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { IncidentStatusBadge, OsBadge, SeverityBadge, Time } from '../../components/badges';
import { ErrorPanel } from '../../components/QueryState';
import { Summary } from '../../components/Summary';
import { Button, KeyValue, Mono, Skeleton, Tags } from '../../components/ui';
import { AgentLink, SystemLink } from './EntityRef';
import { IncidentLifecycle } from './IncidentLifecycle';
import { isMerged, TERMINAL_STATUSES } from './labels';
import { incidentSentence, incidentTone } from './listModel';
import { offersQuiet } from './labels';
import { QuietModal } from './QuietModal';
import { EscalateModal, ResolveModal } from './ResolveModal';
import { t } from '../../i18n';

export function IncidentPane({ id }: { id: string }) {
  const q = useApiQuery<Incident>(`/incidents/${id}`, undefined, { placeholderData: undefined });
  const { can } = useAuth();
  const [dialog, setDialog] = useState<'resolve' | 'escalate' | 'quiet' | null>(null);
  if (q.isError && !q.data) return <ErrorPanel error={q.error} compact onRetry={() => void q.refetch()} />;
  if (!q.data) return <Skeleton rows={8} />;
  const inc = q.data;
  const finished = TERMINAL_STATUSES.includes(inc.status);
  const open = can('incidents:write') && !finished && !isMerged(inc);
  return (
    <div className="stack inc-pane">
      <div className="row">
        <SeverityBadge value={inc.severity} />
        <IncidentStatusBadge status={inc.status} />
        <Mono className="muted">{inc.ref}</Mono>
      </div>
      <Summary tone={incidentTone(inc)}>{incidentSentence(inc)}</Summary>
      <IncidentLifecycle incident={inc} onDecide={() => setDialog('resolve')} onEscalate={() => setDialog('escalate')} />
      <KeyValue
        cols={1}
        items={[
          [t('Assignee'), inc.assignee_name ?? <span className="muted">{t('unassigned')}</span>],
          [t('System'), <SystemLink id={inc.system_id} name={inc.system_name} />],
          [
            t('Host'),
            inc.host || inc.os_family ? (
              <span className="row" style={{ gap: 6, flexWrap: 'nowrap' }}>
                {inc.os_family && inc.agent_kind !== 'device' ? <OsBadge os={inc.os_family} /> : null}
                {inc.agent_id ? <AgentLink id={inc.agent_id} name={inc.agent_name} host={inc.host} kind={inc.agent_kind} /> : <Mono>{inc.host}</Mono>}
              </span>
            ) : null,
          ],
          [t('Rule'), inc.rule_id ? <Link to={`/rules/${encodeURIComponent(inc.rule_id)}`}>{inc.rule?.name ?? inc.rule_id}</Link> : null],
          ['MITRE ATT&CK', inc.mitre?.length ? <Tags tags={inc.mitre} /> : null],
          [t('Last event'), <Time value={inc.last_event_at} />],
        ].filter(([, v]) => v !== null) as [ReactNode, ReactNode][]}
      />
      <div className="row">
        {open ? (
          <Button variant="primary" icon={<CheckCircle2 size={14} />} onClick={() => setDialog('resolve')}>
            {t('Resolve this incident…')}
          </Button>
        ) : null}
        {open ? (
          <Button icon={<ArrowUpRight size={14} />} onClick={() => setDialog('escalate')}>
            {t('Mark for review…')}
          </Button>
        ) : null}
        {can('incidents:write') ? (
          <Button icon={<BellOff size={14} />} onClick={() => setDialog('quiet')}>
            {t('Don’t alert again…')}
          </Button>
        ) : null}
        <Link className="btn" to={`/incidents/${inc.id}`}>
          <ExternalLink size={14} aria-hidden /> {t('Open full page')}
        </Link>
      </div>
      {dialog === 'resolve' ? <ResolveModal inc={inc} onClose={() => setDialog(null)} onResolved={(o) => offersQuiet(o) && setDialog('quiet')} /> : null}
      {dialog === 'quiet' ? <QuietModal inc={inc} onClose={() => setDialog(null)} /> : null}
      {dialog === 'escalate' ? <EscalateModal inc={inc} onClose={() => setDialog(null)} /> : null}
    </div>
  );
}
