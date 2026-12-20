export interface HumanError {
  summary: string;
  hint?: string;
  raw: string;
}

interface Rule {
  test: RegExp;
  summary: string;
  hint?: string;
}

const RULES: Rule[] = [
  { test: /disabled by configuration/i, summary: 'Turned off in the module configuration', hint: 'Enable it in the module settings to start collecting.' },
  {
    test: /os error 10061|econnrefused|connection refused|aktywnie go odmawia/i,
    summary: 'The target refused the connection',
    hint: 'Check that the service is running and that the address and port are correct.',
  },
  {
    test: /timed? ?out|etimedout|os error 10060|deadline exceeded/i,
    summary: 'The request timed out',
    hint: 'The target may be offline or blocked by a firewall. Try again in a moment.',
  },
  {
    test: /enotfound|getaddrinfo|dns|name or service not known|no such host|failed to lookup address|could not resolve host/i,
    summary: 'The host name could not be resolved',
    hint: 'Check the address for typos and that DNS works from the machine making the request.',
  },
  {
    test: /certificate|\btls\b|\bssl\b|x509|handshake/i,
    summary: 'The secure (TLS) connection could not be verified',
    hint: 'The certificate may be expired, self-signed or issued for another name.',
  },
  {
    test: /os error 5\b|error_access_denied|permission denied|eacces|odmowa dost[eę]pu|access (is )?denied/i,
    summary: 'Access denied',
    hint: 'The agent needs higher privileges to read this source.',
  },
  {
    test: /pathnotfound|os error [23]\b|no such file|cannot find (the )?(file|path)|enoent/i,
    summary: 'The file or path was not found',
    hint: 'Check that the path exists on that machine.',
  },
  { test: /\b401\b|unauthori[sz]ed/i, summary: 'Authentication failed', hint: 'Check the credentials or token.' },
  { test: /\b403\b|forbidden/i, summary: 'Not allowed to do this', hint: 'The credentials are valid but lack permission for this action.' },
  { test: /\b404\b|not found/i, summary: 'Not found (404)', hint: 'Check the address or identifier.' },
  { test: /\b429\b|too many requests|rate.?limit/i, summary: 'Rate limit reached', hint: 'Wait a moment and try again.' },
  { test: /\b(?:http|status)\D{0,3}5\d\d\b|\b50[0-4]\b|internal server error|bad gateway|service unavailable|gateway time-?out/i, summary: 'The remote service reported an error', hint: 'This is usually temporary. Try again later.' },
];

export function humanizeError(raw: string | null | undefined): HumanError {
  const text = typeof raw === 'string' ? raw : raw == null ? '' : String(raw);
  const trimmed = text.trim();
  if (!trimmed) return { summary: '', raw: text };
  for (const r of RULES) {
    try {
      if (r.test.test(trimmed)) return { summary: r.summary, hint: r.hint, raw: text };
    } catch {
      // a pattern never throws on strings; keep the mapping total anyway
    }
  }
  const sentence = trimmed.split(/(?<=[.!?])\s|\r?\n/)[0] ?? trimmed;
  const summary = sentence.length > 140 ? `${sentence.slice(0, 139).trimEnd()}…` : sentence;
  return { summary, raw: text };
}
