// The facts of an incident (system, agent, host, rule, MITRE, tags, resolution) with the rarely needed ones
// behind "More details". Used in the header, or in the side rail of a wide page.

import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import type { Incident } from '../../api/types';
import { OsBadge, Time } from '../../components/badges';
import { KeyValue, Mono, Tags } from '../../components/ui';
import { formatNumber, humanize } from '../../lib/format';
import { AgentLink, SystemLink } from './EntityRef';
import { isMerged, TERMINAL_STATUSES } from './labels';

export function IncidentFacts({ inc, cols = 3 }: { inc: Incident; cols?: 1 | 2 | 3 }) {
  const [showMore, setShowMore] = useState(false);
  const merged = isMerged(inc);
  const finished = TERMINAL_STATUSES.includes(inc.status);
  const agentEvents = inc.agent_id ? `/logs?agent=${encodeURIComponent(inc.agent_id)}` : null;

  // what the operator reads first; empty facts are left out
  const facts: [ReactNode, ReactNode][] = [
    ['System', <SystemLink id={inc.system_id} name={inc.system_name} />],
    [
      'Agent',
      inc.agent_id ? (
        <span className="row" style={{ gap: 8 }}>
          <AgentLink id={inc.agent_id} name={inc.agent_name} host={inc.host} />
          {agentEvents ? (
            <Link to={agentEvents} className="small">
              Events
            </Link>
          ) : null}
        </span>
      ) : null,
    ],
    // the OS badge sits in front of the host name: one fact instead of two
    [
      inc.host || !inc.os_family ? 'Host' : 'OS',
      inc.host || inc.os_family ? (
        <span className="row" style={{ gap: 6, flexWrap: 'nowrap' }}>
          {inc.os_family ? <OsBadge os={inc.os_family} /> : null}
          {inc.host ? agentEvents ? <Link to={agentEvents} title="Events of this agent"><Mono>{inc.host}</Mono></Link> : <Mono>{inc.host}</Mono> : null}
        </span>
      ) : null,
    ],
    [
      'Rule',
      inc.rule_id ? (
        inc.rule && inc.rule.name === null ? (
          <span title="The rule no longer exists">
            <Mono>{inc.rule_id}</Mono> <span className="faint small">(deleted)</span>
          </span>
        ) : (
          <Link to={`/rules/${encodeURIComponent(inc.rule_id)}`}>{inc.rule?.name ?? inc.rule_id}</Link>
        )
      ) : null,
    ],
    ['MITRE ATT&CK', inc.mitre?.length ? <Tags tags={inc.mitre} /> : null],
    ['Tags', inc.tags?.length ? <Tags tags={inc.tags} /> : null],
  ];
  if (inc.resolved_at) facts.push(['Resolved', <Time value={inc.resolved_at} absolute />]);
  if (inc.closed_at) facts.push(['Closed', <Time value={inc.closed_at} absolute />]);
  // a reopened incident keeps its old resolution text: say so, and mute it
  if (inc.resolution) {
    facts.push(finished || merged ? ['Resolution', inc.resolution] : ['Previous resolution', <span className="muted prev-resolution">{inc.resolution}</span>]);
  }
  const visibleFacts = facts.filter(([, v]) => v !== null);
  // rarely needed: behind "More details"
  const moreFacts: [ReactNode, ReactNode][] = [
    ['Category', inc.category ? humanize(inc.category) : null],
    ['Events / detections', <Mono>{`${formatNumber(inc.event_count)} / ${formatNumber(inc.detection_count)}`}</Mono>],
    ['First event', <Time value={inc.first_event_at} absolute />],
    ['Last event', <Time value={inc.last_event_at} absolute />],
    ['Opened', <Time value={inc.created_at} absolute />],
    ['Group key', inc.group_key ? <Mono>{inc.group_key}</Mono> : null],
    ['Incident id', <Mono>{inc.id}</Mono>],
  ];
  return (
    <>
      <KeyValue cols={cols} items={visibleFacts} />
      <div>
        <button type="button" className="link-button small" aria-expanded={showMore} onClick={() => setShowMore((o) => !o)}>
          {showMore ? 'Fewer details' : 'More details'}
        </button>
        {showMore ? <KeyValue cols={cols} items={moreFacts} /> : null}
      </div>
    </>
  );
}
