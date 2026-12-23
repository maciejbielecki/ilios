# Texts of the console: English and Polish

The management console speaks English and Polish. English is written in the source and is the key of
its translation; the Polish texts are in `web/src/i18n/pl/`. There is no library: `web/src/i18n/index.ts`
and `T.tsx` are all of it.

## How to add a text

1. Write the English sentence where it is shown, through one of these:

   ```tsx
   import { t, tc, tn } from '../../i18n';
   import { T, TN } from '../../i18n/T';

   t('Close incident')
   t('Rule “{name}” is on.', { name: rule.name })
   tn(n, '{n} computer is silent.', '{n} computers are silent.')      // {n} is filled in and formatted
   tc('button', 'Open')                                              // one English word, two Polish ones
   <T text="Read <a>the guide</a> or ask {who}." tags={{ a: (c) => <Link to="/how-it-works">{c}</Link> }} values={{ who: <b>{name}</b> }} />
   <TN n={n} one="<b>{n}</b> event" other="<b>{n}</b> events" tags={{ b: (c) => <strong>{c}</strong> }} />
   ```

2. Run `npx vitest run src/i18n` in `web/`. It lists every text without a Polish entry, with file and line.
3. Add the entry to the file of the area in `web/src/i18n/pl/` (`common.ts` when several areas use it):

   ```ts
   'Rule “{name}” is on.': 'Reguła „{name}” jest włączona.',
   '{n} computer is silent.|{n} computers are silent.': ['{n} komputer milczy.', '{n} komputery milczą.', '{n} komputerów milczy.'],
   'button|Open': 'Otwórz',
   ```

When an English text is changed, its key changes too: the same test then shows the new text as missing and the old
entry as unused.

## Rules

- **Whole sentences.** Never build a sentence from pieces (`'in ' + range`, `count + ' of ' + noun`): word order and
  endings differ. Give each case its own sentence, or join complete sentences with a space.
- **Every count uses `tn`.** Polish has three forms: 1, 2–4, 5 and more (also 22–24, 32–34 …). `n === 1 ? … : …` around
  texts is a mistake. A list "a, b and c" comes from `listAnd` / `listOr`.
- **Variables stay in the basic form.** Polish declines names, a program cannot. Put a noun in front:
  "komputer {name}", "reguła „{name}”", not "na {name}". The same for words such as a severity: "ważność: {severity}".
- **The text itself is the argument.** `t(variable)` cannot be checked, the test refuses it. Tables of texts call `t` in
  the table; that works at the top of a module too, because the language is loaded before any page module
  (`src/main.tsx`) and a change of the language loads the page again.
- **Never compare a translated text** (`label === 'Open'`). Compare ids.
- **Texts of the server**: ids get a name through `tid('word.false_positive', 'False positive')` or `humanize(id)`, from
  `pl/codes.ts`; whole sentences the server writes go through `tServer(sentence)`, from `pl/sentences.ts`, where `{x}`
  stands for any text. What is not in these files is shown in English. Rule names, messages of events and lines of logs
  are data and are never translated.
- **Not translated**: commands, paths, configuration keys, permission ids, names of products and protocols. A literal
  that must stay as it is goes into the short list `ALLOWED` in `src/i18n/scan.ts`, with the reason.
- Dates, times, numbers and sizes come from `lib/format.ts`, which follows the language.
- Tests run in English. `src/test/polish.ts` opens a page in Polish.

## Style of the Polish texts

Written for an administrator who is not a security specialist.

- Speak to the reader as „Ty”, with a small letter in verbs: „możesz”, „sprawdź”, „wybierz”; „Ty/Twój” with a capital. Do not
  guess a gender: no „zalogował(a)”, „jesteś pewien”; write „Zalogowano”, „Czy na pewno…”.
- Buttons are short commands: „Zapisz”, „Anuluj”, „Usuń”, „Zamknij incydent”. Headings and labels are nouns: „Reguły wykrywania”.
- Only the first word of a heading has a capital letter. Quotation marks are „…”. A range is written 1–5. No long dashes: use
  a comma, a colon or a new sentence.
- Say it plainly and briefly. A Polish word before an English one: „wtyczka”, „powiadomienie”, „dostawca”, „zapora”.
- After „ILIOS” use the third person without declension: „ILIOS zapisuje…”, „serwer ILIOS”.

## Glossary

| English | Polish | Note |
| --- | --- | --- |
| incident | incydent | |
| event | zdarzenie | |
| detection | wykrycie | what a rule found; the function as a whole: wykrywanie |
| (detection) rule | reguła (wykrywania) | |
| to fire (a rule) | zadziałać | „reguła zadziałała 3 razy” |
| severity | ważność | informacyjna, niska, średnia, wysoka, krytyczna |
| criticality (of a system) | znaczenie | |
| confidence | pewność | |
| false positive | fałszywy alarm | |
| true positive | prawdziwe zagrożenie | |
| benign | nieszkodliwe | |
| accepted risk | zaakceptowane ryzyko | |
| suppression, don't alert again | wyciszenie, nie alarmuj więcej | |
| to alert | alarmować | |
| evidence | dowody | |
| timeline | przebieg | |
| assignee, owner | osoba prowadząca | „bez osoby prowadzącej” |
| status: open, investigating, contained, resolved, closed | otwarty, w trakcie analizy, opanowany, rozwiązany, zamknięty | |
| marked for review | oznaczony do sprawdzenia | |
| remediation, response action | działanie naprawcze | plural: działania naprawcze |
| host action, order (to an agent) | działanie agenta, polecenie | „Komputer odmówił”, „polecenie wygasło” |
| isolate, isolation (of a computer) | odciąć od sieci, odcięcie od sieci | never „izolacja” |
| to propose, proposal | zaproponować, propozycja | |
| to approve, approvals | zatwierdzić, do zatwierdzenia | |
| to reject, to withdraw | odrzucić, wycofać | |
| manual task | zadanie ręczne | |
| four-eyes rule | zasada dwóch osób | |
| agent | agent | plural: agenty, agentów |
| computer, host | komputer | |
| system (group of computers) | system | |
| online, offline, silent | połączony, niepołączony, milczy | |
| often off | często wyłączany | |
| to add a computer, to enroll | dodać komputer | |
| install code, enrollment token | kod instalacyjny | |
| to revoke, to disable, to enable | unieważnić, wyłączyć, włączyć | |
| module | moduł | |
| data source, collector | źródło danych | |
| capability | możliwość | |
| plugin, trusted signer | wtyczka, zaufany wydawca | |
| policy (notifications) | zasada powiadomień | |
| policy (agents, privacy, AI data) | zasady | |
| channel | kanał | |
| maintenance window | prace serwisowe | |
| (regular) summary | (regularne) podsumowanie | |
| rollout in stages, stage | aktualizacja etapami, etap | |
| agent build | wersja agenta | |
| collection profile | profil zbierania danych | |
| trigger (notifications) | powód powiadomienia | |
| delivery, delivery log | wysyłka, dziennik wysyłki | |
| throttling | ograniczenie liczby wiadomości | |
| AI provider, model | dostawca AI, model | |
| analysis, verdict | analiza, ocena | |
| routing (models to tasks) | przydział modeli | |
| fallback | model zapasowy | |
| data sent out, egress | dane wysyłane na zewnątrz | |
| stand-in, pseudonym | zamiennik | |
| indicator (threat list) | wskaźnik (lista zagrożeń) | |
| vulnerability, advisory, finding | podatność, biuletyn, wykryta podatność | |
| fingerprint, hash | odcisk, skrót | |
| process, parent process, command line | proces, proces nadrzędny, wiersz polecenia | |
| dashboard, overview | przegląd | |
| report, narrative | raport, opis | |
| audit log | dziennik audytu | |
| passkey, security key | klucz dostępu, klucz sprzętowy | |
| login provider | dostawca logowania | |
| second factor | drugi krok logowania | |
| device without an agent (syslog) | urządzenie bez agenta | its log: dziennik urządzenia |
| draft (of a rule) | szkic (reguły) | |
| settings, expert settings | ustawienia, ustawienia dla ekspertów | |
| retention | czas przechowywania | |
| queue, backlog | kolejka, zaległości | |
| sign of life (heartbeat) | sygnał życia | |
| two-factor authentication, MFA | logowanie dwuetapowe | |
| authenticator app, recovery code | aplikacja uwierzytelniająca, kod odzyskiwania | |
| scope (of a token) | zakres | |
| scope (all agents, a system, one agent) | poziom | |
| to sign in, to sign out | zalogować się, wylogować się | |
| Retry, Try again | Ponów, Spróbuj ponownie | |
