import { Link } from 'react-router';
import { CircleHelp } from 'lucide-react';
import type { Permission } from '../../api/types';
import { useAuth } from '../../auth/AuthContext';
import { FlowDiagram, type FlowNode } from '../../components/FlowDiagram';
import { Summary } from '../../components/Summary';
import { Page, PageHeader, Panel } from '../../components/ui';
import { buildPipeline, STAGE_LABEL, type StageId } from '../overview/model';
import { useOverviewFacts } from '../overview/useOverviewFacts';
import '../../styles/overview.css';
import './help.css';
import { buildDependencyGraph, DEPENDENCY_COLUMNS, GLOSSARY, NEXT_STEPS, STAGE_COPY, STORIES } from './content';
import { t } from '../../i18n';

const STAGES: StageId[] = ['hosts', 'events', 'rules', 'incidents', 'ai', 'response', 'notify'];
const SECTIONS = [
  ['hiw-pipeline', t('The whole picture')],
  ['hiw-stories', t('Three short stories')],
  ['hiw-depends', t('What depends on what')],
  ['hiw-glossary', t('Words used in ILIOS')],
] as const;

export default function HowItWorksPage() {
  const { can } = useAuth();
  const { facts } = useOverviewFacts('24h');
  const pipeline = buildPipeline(facts);
  const graph = buildDependencyGraph(facts);

  const index = (
    <nav className="help-index" aria-label={t('Contents and next steps')}>
      <h2 className="help-index-title">{t('On this page')}</h2>
      <ul className="help-toc">
        {SECTIONS.map(([id, label]) => (
          <li key={id}>
            <a href={`#${id}-title`}>{label}</a>
          </li>
        ))}
      </ul>
      <h2 className="help-index-title">{t('Where to go next')}</h2>
      <ul className="help-next">
        {NEXT_STEPS.filter((s) => can(s.perm as Permission)).map((s) => (
          <li key={s.to}>
            <Link to={s.to}>{s.text}</Link>
          </li>
        ))}
        <li>
          <Link to="/">{t('Back to the Overview')}</Link>
        </li>
      </ul>
    </nav>
  );

  return (
    <Page className="help-page">
      <PageHeader icon={<CircleHelp size={20} />} title={t('How ILIOS works')} subtitle={t('The whole flow in a few minutes, with the numbers of this installation')} />
      <div className="help-layout">
        {index}
        <div className="stack help-main">
        <Summary tone="neutral">
          {t('ILIOS watches your computers, spots suspicious activity, groups it into incidents you can work on, and tells you. Nothing is changed on a host unless you approve it.')}
        </Summary>

        <Panel title={t('The whole picture')} id="hiw-pipeline">
          <p className="help-lead">{t('Seven stages, from the computers you watch to the people who are told. Each box shows the state of this installation right now; click one to open that part of ILIOS.')}</p>
          <FlowDiagram layout="pipeline" label={t('The ILIOS pipeline with live numbers')} nodes={pipeline.nodes} edges={pipeline.edges} />
          <ol className="help-stages">
            {STAGES.map((id, n) => (
              <li className="help-stage" key={id}>
                <h3>
                  {n + 1}. {STAGE_LABEL[id]}
                </h3>
                <p>
                  <strong>{t('What it is.')}</strong> {STAGE_COPY[id].what}
                </p>
                <p>
                  <strong>{t('What you do here.')}</strong> {STAGE_COPY[id].todo}
                </p>
              </li>
            ))}
          </ol>
        </Panel>

        <Panel title={t('Three short stories')} id="hiw-stories">
          <div className="help-stories">
          {STORIES.map((s) => {
            const nodes: FlowNode[] = s.steps.map((st) => ({ id: st.id, label: st.label, sublabel: st.sublabel, icon: st.icon, to: can(st.perm as Permission) ? st.to : undefined }));
            return (
              <div className="help-story" key={s.id}>
                <h3>{s.title}</h3>
                <FlowDiagram layout="pipeline" label={s.title} nodes={nodes} />
                <p>{s.caption}</p>
              </div>
            );
          })}
          </div>
        </Panel>

        <div className="help-pair">
        <Panel title={t('What depends on what')} id="hiw-depends">
          <p className="help-lead">
            {t('Each box needs what is to its left. Point at one to see what feeds it and what it feeds. A box marked “not connected” receives or sends nothing: with no Windows agent, for example, nothing produces the events a Windows rule reads, so that rule can never fire.')}
          </p>
          <div className="help-graph">
          <FlowDiagram layout="columns" label={t('What feeds what in ILIOS')} columns={DEPENDENCY_COLUMNS} nodes={graph.nodes} edges={graph.edges} narrowBelow={1200} maxHeight={760} />
          </div>
        </Panel>

        <Panel title={t('Words used in ILIOS')} id="hiw-glossary">
          <dl className="help-glossary">
            {GLOSSARY.map((g) => (
              <div key={g.term}>
                <dt>{g.term}</dt>
                <dd>
                  {g.text} {can(g.perm) ? <Link to={g.to}>{g.label}</Link> : null}
                </dd>
              </div>
            ))}
          </dl>
        </Panel>
        </div>
        </div>
      </div>
    </Page>
  );
}
