// Minimal local HTTP receiver for end-to-end notification checks.
// Appends one JSON line per request to the given file.
//   node scripts/e2e/webhook-receiver.mjs 18080 data/e2e/webhook.jsonl
import http from 'node:http';
import fs from 'node:fs';

const port = Number(process.argv[2] ?? 18080);
const out = process.argv[3] ?? 'webhook.jsonl';

http
  .createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const headers = { ...req.headers };
      for (const h of Object.keys(headers)) {
        if (/authorization|signature|token|secret/i.test(h)) headers[h] = '<present>';
      }
      fs.appendFileSync(out, JSON.stringify({ at: new Date().toISOString(), method: req.method, url: req.url, headers, body }) + '\n');
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
  })
  .listen(port, '127.0.0.1', () => console.log(`webhook receiver on http://127.0.0.1:${port} -> ${out}`));
