// Payloads captured from a live ILIOS server (trimmed, hostnames neutralised),
// typed for the tests of the Detection Rules pages.

import type {
  Agent,
  DetectionRule,
  DetectionRuleSummary,
  IndicatorImportResult,
  Page,
  PipelineStats,
  RuleTestResult,
  Suppression,
  ThreatIndicator,
  VulnerabilityAdvisory,
  VulnerabilityFinding,
} from '../../../api/types';
import advisories from './advisories.json';
import agents from './agents.json';
import findings from './findings.json';
import indicatorImport from './indicator-import.json';
import indicators from './indicators.json';
import pipelineStats from './pipeline-stats.json';
import ruleBuiltin from './rule-builtin.json';
import ruleCustom from './rule-custom.json';
import ruleInvalid from './rule-invalid.json';
import ruleTest from './rule-test.json';
import rulesList from './rules-list.json';
import suppressions from './suppressions.json';

// JSON imports widen string literals (e.g. severities) to `string`; the shapes are the server's.
function typed<T>(v: unknown): T {
  return v as T;
}

export const fx = {
  rulesList: typed<Page<DetectionRuleSummary>>(rulesList),
  ruleCustom: typed<DetectionRule>(ruleCustom),
  ruleBuiltin: typed<DetectionRule>(ruleBuiltin),
  ruleInvalid,
  ruleTest: typed<RuleTestResult>(ruleTest),
  pipelineStats: typed<PipelineStats>(pipelineStats),
  suppressions: typed<Page<Suppression>>(suppressions),
  indicators: typed<Page<ThreatIndicator>>(indicators),
  indicatorImport: typed<IndicatorImportResult>(indicatorImport),
  findings: typed<Page<VulnerabilityFinding>>(findings),
  advisories: typed<Page<VulnerabilityAdvisory>>(advisories),
  agents: typed<Page<Agent>>(agents),
};
