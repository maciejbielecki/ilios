import type { AiDataPolicy, AiPolicy } from '../../api/types';

/** The AI policy fields that need `ai:egress` to change (REST.md "Egress fields"). */
export const EGRESS_POLICY_FIELDS = ['local_only', 'external', 'local'] as const;

export type AiPolicyPatch = Omit<AiPolicy, (typeof EGRESS_POLICY_FIELDS)[number]> & Partial<Pick<AiPolicy, (typeof EGRESS_POLICY_FIELDS)[number]>>;

/**
 * `PUT /ai/policy` body: only the policy fields (the server denies unknown
 * ones); a budget of 0 means unlimited and is sent as `null` (0 is rejected).
 * Without `ai:egress` the egress fields are omitted (the PUT is a partial
 * patch), so an ai:write user can save the other fields even if an
 * administrator changed the egress settings in the meantime.
 */
export function policyBody(p: AiPolicy, canEgress = true): AiPolicyPatch {
  const base = {
    enabled: p.enabled,
    auto_analyze_min_severity: p.auto_analyze_min_severity,
    verify_min_severity: p.verify_min_severity,
    verify_with_different_model: p.verify_with_different_model,
    max_events_per_prompt: p.max_events_per_prompt,
    daily_token_budget: p.daily_token_budget && p.daily_token_budget > 0 ? p.daily_token_budget : null,
  };
  return canEgress ? { ...base, ...egressBody(p) } : base;
}

function egressBody(p: AiPolicy): Pick<AiPolicy, (typeof EGRESS_POLICY_FIELDS)[number]> {
  const pick = (d: AiDataPolicy): AiDataPolicy => ({
    allow_cmdline: d.allow_cmdline,
    allow_usernames: d.allow_usernames,
    allow_ips: d.allow_ips,
    allow_hostnames: d.allow_hostnames,
    allow_file_paths: d.allow_file_paths,
    allow_raw: d.allow_raw,
  });
  return { local_only: p.local_only, external: pick(p.external), local: pick(p.local) };
}
