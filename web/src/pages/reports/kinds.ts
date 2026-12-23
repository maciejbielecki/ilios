import type { ReportKind } from '../../api/types';
import { t } from '../../i18n';

export const REPORT_KIND_LABEL: Record<ReportKind, string> = {
  incident: t('Incident report'),
  system_summary: t('System summary'),
  security_overview: t('Security overview'),
  compliance_audit: t('Compliance audit'),
};

/** The button that starts a report of the kind. */
export const REPORT_KIND_ACTION: Record<ReportKind, string> = {
  incident: t('Generate incident report'),
  system_summary: t('Generate system summary'),
  security_overview: t('Generate security overview'),
  compliance_audit: t('Generate compliance audit'),
};

export const REPORT_KIND_HINT: Record<ReportKind, string> = {
  incident: t('Facts, detections, timeline, remediation and AI analyses of one incident.'),
  system_summary: t('Agents, incidents, top rules and open vulnerability findings of one system in the period.'),
  security_overview: t('Incidents, top rules and findings across all systems (or one) in the period.'),
  compliance_audit: t('Audit-log integrity, audited actions, users and policies in the period (default 30 days).'),
};
