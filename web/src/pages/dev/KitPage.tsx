// `/dev/kit` (development builds only, not in the navigation): every stage-2 layout component with realistic
// ILIOS data, in several container widths, so the pieces can be measured before the real pages use them.
// `/dev/kit/reading` shows `Page width="reading"` with its aside.

import { useState, type ReactNode } from 'react';
import { Link } from 'react-router';
import { Activity } from 'lucide-react';
import { DataTable, type Column } from '../../components/DataTable';
import { FlowDiagram } from '../../components/FlowDiagram';
import { Lifecycle } from '../../components/Lifecycle';
import { PageGuide, PageGuideTrigger, resetPageGuides } from '../../components/PageGuide';
import { SplitView } from '../../components/SplitView';
import { Summary } from '../../components/Summary';
import { TreeDiagram } from '../../components/TreeDiagram';
import { Button, Field, Input, Page, PageHeader, Panel, Select, Textarea } from '../../components/ui';
import { useIsWide } from '../../lib/useMediaQuery';
import {
  FAILED_STEPS,
  INCIDENT_STEPS,
  FAILED_AND_CURRENT,
  LONG_LABEL_TREE,
  PIPELINE_EDGES,
  PIPELINE_NODES,
  PROCESS_TREE,
  ROUTING_EDGES,
  ROUTING_NODES,
  SMALL_PIPELINE,
  bigTree,
  manyNodes,
} from './kitData';

const WIDTHS: (number | 'full')[] = [360, 720, 1200, 'full'];
const COMPACT_WIDTH = 900; // 7 stages need 1132 px in full and 820 px compact

/** A box of fixed width (never wider than the page) to see a component in a narrow pane. */
function Frame({ width, children }: { width: number | 'full' | 3000; children: ReactNode }) {
  return (
    <div style={{ marginBottom: 18 }}>
      <div className="muted" style={{ marginBottom: 4 }}>
        container: {width === 'full' ? 'full width' : `${width} px`}
      </div>
      <div data-frame={width} style={{ width: width === 'full' ? '100%' : width, maxWidth: '100%', padding: 10, border: '1px dashed var(--border-strong)', borderRadius: 6, background: 'var(--panel)' }}>
        {children}
      </div>
    </div>
  );
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Panel title={title} className="kit-section">
      <div style={{ display: 'flex', flexDirection: 'column' }}>{children}</div>
    </Panel>
  );
}

interface Row {
  id: string;
  host: string;
  os: string;
  agent: string;
  last: string;
  site: string;
  tags: string;
}
const ROWS: Row[] = Array.from({ length: 12 }, (_, i) => ({
  id: `r${i}`, host: `srv-${String(i + 1).padStart(2, '0')}.corp`, os: i % 3 ? 'Linux' : 'Windows', agent: '0.2.0',
  last: `${i + 1} min ago`, site: ['Berlin', 'Warsaw', 'Lyon'][i % 3]!, tags: ['db', 'web', 'edge'][i % 3]!,
}));
const COLS: Column<Row>[] = [
  { id: 'host', header: 'Host', cell: (r) => r.host },
  { id: 'os', header: 'OS', cell: (r) => r.os },
  { id: 'last', header: 'Last seen', cell: (r) => r.last, hideBelow: 'lg' },
  { id: 'site', header: 'Site (from 1920)', cell: (r) => r.site, hideBelow: '2xl' },
  { id: 'agent', header: 'Agent (from 1920)', cell: (r) => r.agent, hideBelow: '2xl' },
  { id: 'tags', header: 'Tags (from 2560)', cell: (r) => r.tags, hideBelow: '3xl' },
];

interface CappedRow {
  id: string;
  title: string;
  tags: string;
}
const CAPPED_ROWS: CappedRow[] = [
  { id: 'c1', title: 'Suspicious PowerShell download cradle executed from a scheduled task on DESKTOP-F7HPTJJ, followed by outbound traffic', tags: 'one' },
  { id: 'c2', title: 'Short title', tags: 'a, b' },
];
const CAPPED_COLS: Column<CappedRow>[] = [
  { id: 'title', header: 'Title', cell: (r) => r.title, maxWidth: 420, nowrap: true },
  { id: 'tags', header: 'Tags', cell: (r) => r.tags, maxWidth: 120 },
  { id: 'status', header: 'Status', cell: () => 'open', width: 128, nowrap: true },
];
const UUID = 'incident_target:0f8fad5b-d9cb-469f-a165-70867728950e:0f8fad5b-d9cb-469f-a165-70867728950e';
const UNBREAKABLE_ROWS: CappedRow[] = [
  { id: 'u1', title: UUID, tags: UUID },
  { id: 'u2', title: 'short', tags: 'one' },
];
const UNBREAKABLE_COLS: Column<CappedRow>[] = [
  { id: 'title', header: 'Title', cell: (r) => <span className="truncate">{r.title}</span>, maxWidth: 240, nowrap: true },
  { id: 'tags', header: 'Tags', cell: (r) => r.tags, maxWidth: 160 },
  { id: 'status', header: 'Status', cell: () => 'open', width: 128, nowrap: true },
];

interface WideRow {
  id: string;
  text: string;
}
const WIDE_TEXT = 'Isolate host srv-01.corp from the network, revoke its agent token and open an incident for the on-call analyst, then wait for a human to confirm the containment before anything else is touched.';
const WIDE_ROWS: WideRow[] = [
  { id: 'w1', text: WIDE_TEXT },
  { id: 'w2', text: 'Short' },
];
const cell = (t: string) => () => t;
const APPROVALS_COLS: Column<WideRow>[] = [
  { id: 'ts', header: 'Time', cell: cell('10:02'), width: 110, nowrap: true },
  { id: 'action', header: 'Action', cell: (r) => <span className="truncate">{r.text}</span>, maxWidth: 700, className: 'cell-grow' },
  { id: 'incident', header: 'Incident', cell: cell('#4021'), width: 120, nowrap: true },
  { id: 'agent', header: 'Agent', cell: cell('srv-01') },
  { id: 'by', header: 'By', cell: cell('anna'), width: 120, nowrap: true },
  { id: 'risk', header: 'Risk', cell: cell('high'), width: 90, nowrap: true },
  { id: 'exp', header: 'Expires', cell: cell('in 2 h'), width: 110, nowrap: true },
  { id: 'act', header: 'Decide', cell: () => <Button size="sm">Review</Button>, width: 250 },
];
const AUDIT_COLS: Column<WideRow>[] = [
  { id: 'ts', header: 'Time', cell: cell('2026-12-20 10:02'), width: 128, nowrap: true },
  { id: 'what', header: 'What happened', cell: (r) => r.text.repeat(2), maxWidth: 900, className: 'cell-grow' },
  { id: 'outcome', header: 'Outcome', cell: cell('ok'), width: 90, nowrap: true },
  { id: 'ip', header: 'IP', cell: cell('203.0.113.9'), width: 130, nowrap: true },
  { id: 'actor', header: 'Actor', cell: cell('anna@corp'), width: 170, nowrap: true },
  { id: 'target', header: 'Target', cell: cell('agent:0f8f…'), width: 240, maxWidth: 240, nowrap: true },
  { id: 'action', header: 'Action id', cell: cell('remediation.approve'), width: 240, maxWidth: 240, nowrap: true },
  { id: 'id', header: 'Id', cell: cell('4021'), width: 70, nowrap: true },
];

function SplitDemo({ width, placeholder }: { width: number | 'full'; placeholder?: boolean }) {
  const [open, setOpen] = useState<string | null>(null);
  return (
    <Frame width={width}>
      <SplitView
        open={open !== null}
        onClose={() => setOpen(null)}
        title={open ?? ''}
        detail={<p>Detail of {open}. Own scroll, sticky under the top bar.</p>}
        placeholder={placeholder ? <p className="muted">Select a host to see its details here. (Pane kept from 1500 px in this demo; pages use keepPaneFrom={2200}.)</p> : undefined}
        keepPaneFrom={placeholder ? 1500 : undefined}
      >
        {(docked) => (
          <>
            <p className="muted">{docked ? 'Docked pane' : 'Drawer mode'} (docked from a 1500 px container)</p>
            <DataTable columns={COLS.slice(0, 3)} rows={ROWS} rowKey={(r) => r.id} onRowClick={(r) => setOpen(r.host)} activeKey={ROWS.find((r) => r.host === open)?.id} />
          </>
        )}
      </SplitView>
    </Frame>
  );
}

export default function KitPage() {
  const w2 = useIsWide(1920);
  const w3 = useIsWide(2560);
  const many = manyNodes(30);
  return (
    <Page>
      <PageHeader
        title="UI kit (development)"
        subtitle={`Viewport breakpoints now: 2xl ${w2 ? 'yes' : 'no'}, 3xl ${w3 ? 'yes' : 'no'}.`}
        actions={
          <>
            <PageGuideTrigger id="dev-kit" />
            <Button variant="ghost" size="sm" onClick={resetPageGuides}>
              Show the explanations again
            </Button>
            <Link className="btn btn-secondary btn-sm" to="/dev/kit/reading">
              Reading page
            </Link>
          </>
        }
      />
      <PageGuide id="dev-kit" title="How this page works" steps={[{ title: 'Frames', text: 'Each component is shown in a 360, 720, 1200 px and a full-width container.' }, { title: 'Breakpoints', text: 'Resize the window across 1440, 1920 and 2560 px.' }]}>
        <p>This is the living reference for the stage 2 layout pieces. It is only available in development builds.</p>
        <FlowDiagram label="Guide example" nodes={SMALL_PIPELINE} />
      </PageGuide>

      <Section title="Summary">
        <Summary tone="warn" icon={Activity} actions={<Button size="sm">Review</Button>}>
          <strong>3 incidents</strong> are waiting for a decision. Everything else is quiet.
        </Summary>
        <Summary tone="ok">All 14 agents are reporting.</Summary>
        <Summary tone="bad">Notifications are not set up: nobody will be told about a new incident.</Summary>
        <Summary tone="off">AI analysis is switched off.</Summary>
        <Summary>Neutral lead sentence: the quiet info icon is the default, and there is no empty gap before the text.</Summary>
        <p className="muted">Actions next to the text (text at most 110ch; 3440 px: the button follows the text, not the far right edge). At 375 px they wrap under the text, and the icon is on the first line:</p>
        <Frame width={375}>
          <Summary tone="warn" actions={<Button size="sm">Review the three incidents</Button>}>
            <strong>3 incidents</strong> are waiting for a decision, and nothing else needs you today.
          </Summary>
          <Summary actions={<Button size="sm" variant="secondary">Open the guide</Button>}>Neutral with actions.</Summary>
        </Frame>
        <Summary tone="ok" actions={<Button size="sm" variant="secondary">View agents</Button>}>All 14 agents are reporting.</Summary>
        <Summary tone="warn" icon={Activity} actions={<Button size="sm" variant="secondary">Open the guide</Button>}>
          A long sentence to show the 110ch cap on a very wide screen: the line never runs 3000 px, and the action stays next to it instead of at the right edge of the box. Keep reading.
        </Summary>
      </Section>

      <Section title="Type scale and grids">
        <p style={{ fontSize: 'var(--fs)' }}>Body text (--fs). <span style={{ fontSize: 'var(--fs-sm)' }}>Small (--fs-sm). </span><span style={{ fontSize: 'var(--fs-xs)' }}>Extra small (--fs-xs).</span></p>
        <div className="dash-grid" data-testid="dash-grid">
          {Array.from({ length: 4 }, (_, i) => (
            <Panel key={i} title={`col-6 col-2xl-4 col-3xl-3 (#${i + 1})`} className="col-6 col-2xl-4 col-3xl-3">
              Spans 6 of 12; 4 of 12 from 1920; 3 of 12 from 2560.
            </Panel>
          ))}
        </div>
        <div className="grid-fluid" style={{ marginTop: 14 }}>
          {Array.from({ length: 5 }, (_, i) => (
            <Panel key={i} title={`grid-fluid #${i + 1}`}>Columns of at least 320 px.</Panel>
          ))}
        </div>
        <div style={{ marginTop: 14 }}>
          <DataTable columns={COLS} rows={ROWS} rowKey={(r) => r.id} caption="Extra columns on wide screens" />
        </div>
      </Section>

      <Section title="FlowDiagram: pipeline">
        <p className="muted">
          Seven nodes, two labelled edges: all nodes are equal (at most 240 px; wider containers get a centred strip), only the two labelled arrows are 76 px wide.
          The 1200 px frame goes vertical with nodes of at most 420 px (no two-row mode: see the component notes). The last frame is left-aligned (align=&quot;start&quot;).
        </p>
        <p className="muted">
          900 px frame: below the full need (1132 px) and above the compact one (820 px): still one row, 100+ px nodes, 20 px arrows, labels in tooltips.
        </p>
        <Frame width={COMPACT_WIDTH}>
          <FlowDiagram label="How ILIOS works (compact)" nodes={PIPELINE_NODES} edges={PIPELINE_EDGES} />
        </Frame>
        {WIDTHS.map((w) => (
          <Frame key={w} width={w}>
            <FlowDiagram label={`How ILIOS works (${w})`} nodes={PIPELINE_NODES} edges={PIPELINE_EDGES} />
          </Frame>
        ))}
        <Frame width={720}>
          <FlowDiagram label="Enrolling an agent" nodes={SMALL_PIPELINE} />
        </Frame>
        <Frame width="full">
          <FlowDiagram label="How ILIOS works (left-aligned)" align="start" nodes={PIPELINE_NODES} edges={PIPELINE_EDGES} />
        </Frame>
      </Section>

      <Section title="FlowDiagram: columns">
        {WIDTHS.map((w) => (
          <Frame key={w} width={w}>
            <FlowDiagram layout="columns" label={`Who is told about what (${w})`} columns={['When this happens', 'Policy', 'Send to']} nodes={ROUTING_NODES} edges={ROUTING_EDGES} />
          </Frame>
        ))}
        <Frame width="full">
          <FlowDiagram layout="columns" align="start" label="Routing, left-aligned" columns={['When this happens', 'Policy', 'Send to']} nodes={ROUTING_NODES} edges={ROUTING_EDGES} />
        </Frame>
        <Frame width="full">
          <FlowDiagram layout="columns" label="30 per column" columns={['Sources', 'Destinations']} nodes={many.nodes} edges={many.edges} maxHeight={420} />
        </Frame>
      </Section>

      <Section title="TreeDiagram">
        <p className="muted">
          <code>highlight</code> means &quot;the one item you are looking at&quot; (aria-current and the spoken sentence, first one only); problem nodes use <code>tone</code> + <code>badge</code>, as in the trees below.
        </p>
        <p className="muted">Long labels: one line with an ellipsis, the full text in the tooltip; connectors meet the chevron centre and run to the label.</p>
        <Frame width={360}>
          <TreeDiagram label="Long labels (360)" nodes={LONG_LABEL_TREE} defaultOpenDepth={4} />
        </Frame>
        {[360, 720, 'full' as const].map((w) => (
          <Frame key={w} width={w}>
            <TreeDiagram label={`Process tree (${w})`} nodes={PROCESS_TREE} />
          </Frame>
        ))}
        <Frame width={720}>
          <TreeDiagram label="Fleet (41 + 320 nodes)" nodes={bigTree()} maxChildren={12} />
        </Frame>
      </Section>

      <Section title="Lifecycle">
        <p className="muted">
          Horizontal steps are at most 240 px and left-aligned; the block under them has a caret on the current step. The 360 px frames are vertical: the failed step&apos;s block uses the error colours there too.
        </p>
        <p className="muted">A failed step and a current step both with a block: the failed step&apos;s is shown (error colours, caret on it), here horizontal and at 360 px.</p>
        {(['full', 360] as const).map((w) => (
          <Frame key={w} width={w}>
            <Lifecycle label={`Failed and current (${w})`} steps={FAILED_AND_CURRENT.map((st) => (st.next ? { ...st, next: <>{st.next} <Button size="sm">Do it</Button></> } : st))} />
          </Frame>
        ))}
        <Frame width="full">
          <Lifecycle label="Centred" align="center" steps={INCIDENT_STEPS.map((s) => (s.state === 'current' ? { ...s, next: <>Containment needs a decision. <Button size="sm">Review approval</Button></> } : s))} />
        </Frame>
        {WIDTHS.map((w) => (
          <Frame key={w} width={w}>
            <Lifecycle
              label={`Incident progress (${w})`}
              steps={INCIDENT_STEPS.map((s) => (s.state === 'current' ? { ...s, next: <>Containment needs a decision. <Button size="sm">Review approval</Button></> } : s))}
            />
            <div style={{ height: 14 }} />
            <Lifecycle label={`Enrolment (${w})`} steps={FAILED_STEPS.map((s) => (s.state === 'failed' ? { ...s, next: <>Fix the machine clock, then <Button size="sm">Retry</Button></> } : s))} />
          </Frame>
        ))}
      </Section>

      <Section title="Form fields">
        <p className="muted">Inputs and selects inside a field stop at 480 px, textareas at 720 px; <code>className=&quot;is-wide&quot;</code> on the field opts out. The two selects in the header of this panel are not stretched.</p>
        <div style={{ display: 'flex', gap: 8, marginBottom: 12 }} className="page-actions">
          <Select aria-label="Range" options={['Last hour', 'Last day']} />
          <Select aria-label="Site" options={['All sites', 'Berlin']} />
        </div>
        <Frame width="full">
          <Field label="Name" htmlFor="kit-name" hint="480 px at most"><Input id="kit-name" defaultValue="srv-01.corp" /></Field>
          <Field label="Site" htmlFor="kit-site"><Select id="kit-site" options={['Berlin', 'Warsaw']} /></Field>
          <Field label="Notes" htmlFor="kit-notes" hint="720 px at most"><Textarea id="kit-notes" rows={3} defaultValue="Free text" /></Field>
          <Field label="Pattern (opted out)" htmlFor="kit-wide" className="is-wide" hint="is-wide: as wide as its container"><Input id="kit-wide" mono defaultValue="process.name: *" /></Field>
        </Frame>
      </Section>

      <Section title="DataTable: capped columns">
        <p className="muted">
          Three cases in frames of 900, 1920 and 3000 px (clamped to the page width on a small screen; a frame&apos;s content is 22 px narrower: 10 px padding + 1 px border on each side). Test ids: <code>kit-table-&lt;case&gt;-&lt;frame&gt;</code>, columns <code>…-col-title|tags|status|rest</code>.
          Expected: <strong>capped</strong>: title 420, tags at most 120 (its text + 20), status 128; the table is their sum and does not stretch.{' '}
          <strong>mixed</strong>: title 420, tags 120, status 128 exactly, the table is the frame (at most 1800 px: table-level maxWidth) and the &quot;rest&quot; column takes the difference (878 − 668 = 210 in the 900 frame, 1132 in the others).{' '}
          <strong>unbreakable</strong>: title 240, tags 160 (the string wraps inside), status 128; the table is 528 px and never overflows its wrapper.
        </p>
        {([900, 1920, 3000] as const).map((w) => (
          <Frame key={`a${w}`} width={w}>
            <DataTable testId={`kit-table-capped-${w}`} columns={CAPPED_COLS} rows={CAPPED_ROWS} rowKey={(r) => r.id} caption={`All columns capped (${w})`} />
          </Frame>
        ))}
        {([900, 1920, 3000] as const).map((w) => (
          <Frame key={`b${w}`} width={w}>
            <DataTable testId={`kit-table-mixed-${w}`} maxWidth={1800} columns={[...CAPPED_COLS, { id: 'rest', header: 'Takes the rest', cell: () => 'uncapped column' }]} rows={CAPPED_ROWS} rowKey={(r) => r.id} caption={`One uncapped column (${w})`} />
          </Frame>
        ))}
        {([900, 1920, 3000] as const).map((w) => (
          <Frame key={`c${w}`} width={w}>
            <DataTable testId={`kit-table-unbreakable-${w}`} columns={UNBREAKABLE_COLS} rows={UNBREAKABLE_ROWS} rowKey={(r) => r.id} caption={`Unbreakable content (${w})`} />
          </Frame>
        ))}
        <p className="muted">
          Two cases from real pages. <strong>approvals</strong> (1700 px frame): ts 110, action capped at 700 (long text, with a page&apos;s <code>cell-grow</code>), incident 120, agent uncapped and short, by 120, risk 90, exp 110, act 250:
          expected action 700, agent = its content (≈ 65), the table = 110 + 700 + 120 + ≈65 + 120 + 90 + 110 + 250 ≈ 1565 px, narrower than the frame (1678).{' '}
          <strong>audit</strong> (2120 px frame): ts 128, what capped at 900 with <code>cell-grow</code> and no width, outcome 90, ip 130, actor 170, target 240, action 240, id 70: expected what 900, table = their sum = 1968 px.
          Last: the same approvals-like columns with <code>grow</code> on the action column: the table is the frame, only that column takes the excess.
        </p>
        <Frame width={1700}>
          <DataTable testId="kit-table-approvals-1700" columns={APPROVALS_COLS} rows={WIDE_ROWS} rowKey={(r) => r.id} caption="Approvals-like" />
        </Frame>
        <Frame width={2120}>
          <DataTable testId="kit-table-audit-2120" columns={AUDIT_COLS} rows={WIDE_ROWS} rowKey={(r) => r.id} caption="Audit-like" />
        </Frame>
        <Frame width={1700}>
          <DataTable testId="kit-table-grow-1700" columns={APPROVALS_COLS.map((c) => (c.id === 'action' ? { ...c, grow: true } : c))} rows={WIDE_ROWS} rowKey={(r) => r.id} caption="Grow column" />
        </Frame>
      </Section>

      <Section title="SplitView">
        <SplitDemo width={1200} />
        <SplitDemo width="full" />
        <p className="muted">With a placeholder: the pane column is there from 1500 px of container width, also while nothing is selected (no close button until a row is opened).</p>
        <SplitDemo width="full" placeholder />
      </Section>
    </Page>
  );
}

/** `/dev/kit/reading`: the "reading" page width with an aside. */
export function KitReadingPage() {
  return (
    <Page width="reading" aside={<Panel title="What this does">Sticky from 1440 px, below the form under that. About 380 px wide.</Panel>} asideLabel="About this form">
      <PageHeader title="Reading width (development)" subtitle="A column of at most 1080 px, centred." actions={<Link className="btn btn-secondary btn-sm" to="/dev/kit">Back to the kit</Link>} />
      <Panel title="A form">
        {Array.from({ length: 6 }, (_, i) => (
          <p key={i}>Field {i + 1}. The column never stretches past 1080 px and is centred together with the aside on a wide screen.</p>
        ))}
      </Panel>
      <Panel title="More">
        {Array.from({ length: 24 }, (_, i) => (
          <p key={i}>Row {i + 1}: scroll to see the aside stay under the top bar.</p>
        ))}
      </Panel>
    </Page>
  );
}
