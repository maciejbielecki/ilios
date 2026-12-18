import type { ReportKind } from '../../api/types';

export const REPORT_KIND_LABEL: Record<ReportKind, string> = {
  incident: 'Incident report',
  system_summary: 'System summary',
  security_overview: 'Security overview',
  compliance_audit: 'Compliance audit',
};

export const REPORT_KIND_HINT: Record<ReportKind, string> = {
  incident: 'Facts, detections, timeline, remediation and AI analyses of one incident.',
  system_summary: 'Agents, incidents, top rules and open vulnerability findings of one system in the period.',
  security_overview: 'Incidents, top rules and findings across all systems (or one) in the period.',
  compliance_audit: 'Audit-log integrity, audited actions, users and policies in the period (default 30 days).',
};
