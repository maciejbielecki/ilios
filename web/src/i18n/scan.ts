// Test helper: reads the source of the console and lists the texts it shows (`texts.test.ts`).
// It looks at the syntax only, so it is fast; what it cannot judge is in ALLOWED with the reason.

import ts from 'typescript';

export interface Use {
  key: string;
  file: string;
  line: number;
  plural: boolean;
}
export interface Finding {
  file: string;
  line: number;
  text: string;
}

const SOURCES = import.meta.glob<string>(['../**/*.ts', '../**/*.tsx', '!../**/*.test.*', '!../test/**', '!../i18n/**', '!../pages/dev/**'], { query: '?raw', import: 'default', eager: true });

/** Text that is on purpose not translated: names, commands, formats. Keep it short and say why. */
const ALLOWED: { why: string; file?: RegExp; text: RegExp }[] = [
  { why: 'names of products, systems and formats', text: /^(ILIOS|Windows|Linux|macOS|Mac|Android|PostgreSQL|PowerShell|JSON|YAML|Markdown|Bash|null|IBM Plex \w+|MITRE ATT&CK|Ollama|LM Studio|Anthropic|Gemini|Microsoft Entra ID|Keycloak|Google|Debian|Ubuntu|Rocky Linux|Red Hat)$/ },
  { why: 'the default of a protocol field', text: /^openid profile email$/ },
  { why: 'commands to copy', text: /^(sudo|msiexec|tar|curl|Import-Certificate|Restart-Service|Select-String|& "\$env)\b/ },
  { why: 'commands to copy', text: /^& "\$env/ },
  { why: 'commands and paths to copy', text: /^(ilios-agent response (check|release)$|%ProgramData%)/ },
  { why: 'CSS and media queries', text: /^(\((prefers|min|max)-|repeat\(|calc\(|minmax\(|\w+ solid |var\(|linear-gradient)/ },
  { why: 'units that are the same everywhere', text: /^… ?(px|ms|MB|KB|MiB|KiB)$/ },
  { why: 'CSS selectors', text: /\[[\w-]+(="?[^\]]*"?)?\]|^(input|a|button), / },
  { why: 'keys of the keyboard', text: /^(Enter|Escape|Tab|Home|End|Arrow\w+|Page\w+|Backspace|Delete)$/ },
  { why: 'the start of an address as an example', text: /^https?:\/\// },
  { why: 'parts of English names; the Polish name has the id `field.<key>`', file: /^lib\/schema\.ts$/, text: /^(command line|user names?)$/ },
  { why: 'is there for both languages', file: /LanguageSwitch/, text: /^Language \/ Język$/ },
  { why: 'YAML of rules: data, stored and matched in English', file: /^pages\/rules\/ruleFromEvent\.ts$/, text: /./ },
  { why: 'YAML of rules', file: /^pages\/rules\/ruleTemplates\.ts$/, text: /^# Starting point/ },
  { why: 'examples of values', file: /^pages\/rules\/(conditions|ConditionsEditor|VulnerabilitiesPanel)\.tsx?$/, text: /^(C:\\Program Files\\|Spooler$|process\.name$|backup\*\.exe$|\{"id": "GHSA-)/ },
  { why: 'rewrites the English reasons of an agent; the Polish ones are in moduleTexts.ts', file: /^pages\/modules\/englishReason\.ts$/, text: /./ },
  { why: 'the reason that is stored with a suppression: data', file: /^pages\/incidents\/quietModel\.ts$/, text: /^Created from … ?\.$/ },
  { why: 'a check that only the tests use', file: /ruleYamlCheck\.ts$/, text: /./ },
  { why: 'messages for developers', text: / outside \w+Provider$|^ws-ticket refused/ },
];

/** Attributes that never hold visible text. */
const PLAIN_ATTRIBUTES = new Set(['className', 'to', 'href', 'id', 'key', 'type', 'htmlFor', 'name', 'role', 'rel', 'target', 'autoComplete', 'inputMode', 'variant', 'size', 'tone', 'src', 'width', 'viewBox', 'd', 'align', 'path', 'transform', 'points', 'preserveAspectRatio']);
/** Attributes whose value is visible even when it is one lower-case word. */
const TEXT_ATTRIBUTES = new Set(['label', 'title', 'aria-label', 'aria-description', 'placeholder', 'hint', 'alt', 'description', 'subtitle', 'message', 'confirmLabel']);
const TRANSLATES = new Set(['t', 'tc', 'tn']);
/** Calls whose string arguments are data. */
const DATA_CALLS = /^(cx|tid|Symbol|console\.\w+|api\.\w+|apiUrl|navigate|useApi\w+|.*\.(includes|startsWith|endsWith|split|replace|replaceAll|indexOf|test|exec|match|get|set|has|append|querySelector|querySelectorAll|getItem|setItem|removeItem|addEventListener|removeEventListener|localeCompare|createElement|matchMedia|closest|matches|join|setAttribute))$/;

const words = (s: string) => /[A-Za-zÀ-ž]{2}/.test(s);
/** Looks like something for people: starts with a capitalised word or has words separated by a space. */
const textual = (s: string) => (/^[^A-Za-z]*[A-Z][a-z]+/.test(s) && !/^[A-Z][a-z]+[A-Z]/.test(s)) || /[A-Za-z,:;.)] [A-Za-z(]/.test(s);

const literal = (n: ts.Node | undefined): string | null => {
  if (!n) return null;
  if (ts.isStringLiteralLike(n)) return n.text;
  if (ts.isJsxExpression(n)) return literal(n.expression);
  return null;
};

export function scanSource(file: string, text: string): { uses: Use[]; findings: Finding[]; dynamic: Finding[] } {
  const uses: Use[] = [];
  const findings: Finding[] = [];
  const dynamic: Finding[] = [];
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, file.endsWith('x') ? ts.ScriptKind.TSX : ts.ScriptKind.TS);
  const line = (n: ts.Node) => sf.getLineAndCharacterOfPosition(n.getStart(sf)).line + 1;
  const addUse = (n: ts.Node, key: string, plural = false) => uses.push({ key, file, line: line(n), plural });
  const found = (n: ts.Node, s: string) => {
    const shown = s.replace(/\s+/g, ' ').trim();
    if (!ALLOWED.some((a) => (!a.file || a.file.test(file)) && a.text.test(shown))) findings.push({ file, line: line(n), text: shown });
  };

  const call = (n: ts.CallExpression, name: string) => {
    const [a, b, c] = n.arguments;
    const [x, y, z] = [literal(a), literal(b), literal(c)];
    if (name === 't' && x !== null) addUse(n, x);
    else if (name === 'tc' && x !== null && y !== null) addUse(n, `${x}|${y}`);
    else if (name === 'tn' && y !== null && z !== null) addUse(n, `${y}|${z}`, true);
    else dynamic.push({ file, line: line(n), text: n.getText(sf).slice(0, 120) });
  };

  const element = (n: ts.JsxSelfClosingElement, name: string) => {
    const attr = (wanted: string) => {
      const found = n.attributes.properties.find((p): p is ts.JsxAttribute => ts.isJsxAttribute(p) && p.name.getText(sf) === wanted);
      return literal(found?.initializer);
    };
    const [x, one, other] = [attr('text'), attr('one'), attr('other')];
    if (name === 'T' && x !== null) addUse(n, x);
    else if (name === 'TN' && one !== null && other !== null) addUse(n, `${one}|${other}`, true);
    else dynamic.push({ file, line: line(n), text: n.getText(sf).slice(0, 120) });
  };

  const isData = (n: ts.Node): boolean => {
    let at = n;
    while (ts.isParenthesizedExpression(at.parent) || ts.isConditionalExpression(at.parent) || (ts.isBinaryExpression(at.parent) && /^(\?\?|\|\||&&|\+)$/.test(at.parent.operatorToken.getText(sf)))) at = at.parent;
    const p = at.parent;
    if (ts.isBinaryExpression(p) && /^[!=]==?$/.test(p.operatorToken.getText(sf))) return true;
    if (ts.isBinaryExpression(p) && ts.isElementAccessExpression(p.left)) return false;
    if (ts.isCaseClause(p) || ts.isLiteralTypeNode(p) || ts.isElementAccessExpression(p) || ts.isExternalModuleReference(p)) return true;
    if (ts.isPropertyAssignment(p) && p.name === at) return true;
    if (ts.isCallExpression(p)) return DATA_CALLS.test(p.expression.getText(sf)) || p.expression.kind === ts.SyntaxKind.ImportKeyword;
    if (ts.isJsxExpression(p) && ts.isJsxAttribute(p.parent)) return PLAIN_ATTRIBUTES.has(p.parent.name.getText(sf));
    return ts.isNewExpression(p) && /^(RegExp|Set|Map|URL|Intl\..*|DOMException)$/.test(p.expression.getText(sf));
  };

  const visit = (n: ts.Node): void => {
    if (ts.isImportDeclaration(n) || ts.isExportDeclaration(n) || ts.isTypeNode(n) || ts.isInterfaceDeclaration(n)) return;
    if (ts.isCallExpression(n) && ts.isIdentifier(n.expression) && TRANSLATES.has(n.expression.text)) {
      call(n, n.expression.text);
      n.arguments.filter((a) => literal(a) === null).forEach(visit);
      return;
    }
    if (ts.isJsxSelfClosingElement(n) && /^TN?$/.test(n.tagName.getText(sf))) {
      element(n, n.tagName.getText(sf));
      n.attributes.properties.filter((p) => ts.isJsxAttribute(p) && !['text', 'one', 'other'].includes(p.name.getText(sf))).forEach(visit);
      return;
    }
    if (ts.isJsxText(n)) {
      if (words(n.text)) found(n, n.text);
      return;
    }
    if (ts.isJsxAttribute(n) && n.initializer && ts.isStringLiteral(n.initializer)) {
      const name = n.name.getText(sf);
      const s = n.initializer.text;
      if (!PLAIN_ATTRIBUTES.has(name) && (TEXT_ATTRIBUTES.has(name) ? words(s) : textual(s))) found(n, s);
      return;
    }
    if (ts.isStringLiteralLike(n)) {
      if (textual(n.text) && !isData(n)) found(n, n.text);
      return;
    }
    if (ts.isTemplateExpression(n)) {
      const parts = [n.head.text, ...n.templateSpans.map((s) => s.literal.text)];
      // a number stands for each value: `${a}: ${b}` holds no words, `${n} more` does
      const shape = parts.join('0');
      if (!isData(n) && (textual(shape) || /(^|[ (·:,])[A-Za-z]{2,}([ ),:.]|$)/.test(shape)) && /[ A-Z]/.test(shape)) found(n, parts.join('…'));
      n.templateSpans.forEach((s) => visit(s.expression));
      return;
    }
    ts.forEachChild(n, visit);
  };
  visit(sf);
  return { uses, findings, dynamic };
}

export function scanConsole() {
  const all = Object.entries(SOURCES).map(([file, text]) => scanSource(file.replace(/^\.\.\//, ''), text));
  return { uses: all.flatMap((r) => r.uses), findings: all.flatMap((r) => r.findings), dynamic: all.flatMap((r) => r.dynamic) };
}
