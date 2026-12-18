// OpenAI-compatible stand-in for a local model server, for end-to-end checks of the
// ILIOS AI pipeline WITHOUT a real model. It proves the wiring (provider config, routing,
// prompt construction, output validation, verification, storage) — not model quality.
// Every request is appended to the log file so the exact prompt the server sends can be inspected.
//   node scripts/e2e/mock-llm.mjs 18090 data/e2e/mock-llm.jsonl
import http from 'node:http';
import fs from 'node:fs';

const port = Number(process.argv[2] ?? 18090);
const out = process.argv[3] ?? 'mock-llm.jsonl';
const models = ['mock-analyst', 'mock-verifier'];

const text = (b) => (b.messages ?? []).map((m) => (typeof m.content === 'string' ? m.content : JSON.stringify(m.content))).join('\n');

function answer(body) {
  const p = text(body);
  if (p.includes('PRIMARY ANALYSIS')) {
    return { agreement: 'agree', verdict: 'needs_review', severity: 'medium', confidence: 0.7, reasoning: 'Mock verifier: the evidence supports the primary analysis.' };
  }
  if (p.toLowerCase().includes('security report')) {
    return { title: 'Mock narrative', markdown: '## Narrative (mock model)\n\nThis text comes from the end-to-end mock model, not from a real LLM.' };
  }
  return {
    verdict: 'needs_review',
    severity: 'medium',
    confidence: 0.75,
    summary: 'Mock model: an encoded PowerShell command was started interactively; needs review until the operator confirms it.',
    potential_impact: 'Obfuscated commands can hide download or credential-access activity.',
    recommended_actions: ['Decode and review the command', 'Confirm with the user who ran it'],
    reasoning: 'Mock reasoning from the stand-in model.',
    mitre: ['T1059.001', 'T1027'],
    false_positive_likelihood: 0.4,
    key_findings: ['powershell.exe started with -EncodedCommand'],
    proposed_remediations: [],
  };
}

http
  .createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      let body = {};
      try { body = raw ? JSON.parse(raw) : {}; } catch { /* keep {} */ }
      fs.appendFileSync(out, JSON.stringify({ at: new Date().toISOString(), method: req.method, url: req.url, auth: Boolean(req.headers.authorization), body }) + '\n');
      res.setHeader('content-type', 'application/json');
      if (req.method === 'GET' && req.url.endsWith('/models')) {
        res.end(JSON.stringify({ object: 'list', data: models.map((id) => ({ id, object: 'model', owned_by: 'ilios-e2e-mock' })) }));
      } else if (req.method === 'POST' && req.url.endsWith('/chat/completions')) {
        const content = JSON.stringify(answer(body));
        res.end(JSON.stringify({
          id: 'chatcmpl-mock', object: 'chat.completion', created: Math.floor(Date.now() / 1000), model: body.model ?? models[0],
          choices: [{ index: 0, message: { role: 'assistant', content }, finish_reason: 'stop' }],
          usage: { prompt_tokens: Math.ceil(text(body).length / 4), completion_tokens: Math.ceil(content.length / 4), total_tokens: Math.ceil((text(body).length + content.length) / 4) },
        }));
      } else {
        res.statusCode = 404;
        res.end('{"error":{"message":"not found"}}');
      }
    });
  })
  .listen(port, '127.0.0.1', () => console.log(`mock LLM on http://127.0.0.1:${port} -> ${out}`));
