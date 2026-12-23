/**
 * English sentences of the built-in modules, see `tServer`: descriptions of the modules and of their settings
 * (manifests in the Rust crates) and what the modules say about their state. The first entry that fits is used, so
 * whole sentences stand before those with a placeholder.
 */
export const moduleTexts: Record<string, string> = {
  // modules of every operating system
  'Detects changes and drift of configuration files against an accepted baseline, with redacted diffs.':
    'Wykrywa zmiany plików konfiguracyjnych względem przyjętego stanu wzorcowego i pokazuje różnice z ukrytymi poufnymi danymi.',
  'SHA-256 baseline of critical files with real-time change detection, periodic verification, and detection of executables appearing in temp and download directories.':
    'Zapamiętuje skróty SHA-256 ważnych plików, wykrywa ich zmiany na bieżąco i okresowo je sprawdza. Wykrywa też pliki wykonywalne, które pojawiają się w katalogach tymczasowych i pobranych plików.',
  'HTTP(S), TCP and process availability checks with state-change events, restart detection, latency metrics and latency anomaly detection.':
    'Sprawdza, czy działają usługi HTTP(S), porty TCP i procesy. Zgłasza zmiany stanu i ponowne uruchomienia, mierzy czas odpowiedzi i wykrywa jego nietypowe wartości.',
  'Tails application log files (rotation aware) and parses nginx/apache/syslog/JSON/regex formats into log and application-error events.':
    'Na bieżąco czyta pliki dzienników aplikacji (także po ich rotacji) i zamienia wpisy w formatach nginx, apache, syslog, JSON lub opisanych wyrażeniem regularnym na zdarzenia.',
  'CPU, load, memory, swap, disk usage and I/O, network rates and errors, process count and uptime, with optional sustained-threshold alerts.':
    'Mierzy użycie procesora, obciążenie, pamięć, plik wymiany, zajętość i pracę dysków, ruch i błędy sieci, liczbę procesów i czas działania. Może alarmować po dłuższym przekroczeniu progu.',
  'Finds private keys, cloud/platform tokens, hard-coded passwords and world-readable .env files; reports a salted fingerprint, never the secret.':
    'Znajduje klucze prywatne, tokeny usług chmurowych, hasła zapisane w plikach oraz pliki .env, które może odczytać każdy. Zgłasza tylko odcisk z solą, nigdy samą tajną wartość.',
  'Failed logins, user/permission/schema changes, admin operations, bulk reads and suspicious queries from PostgreSQL, MySQL/MariaDB, SQL Server and MongoDB logs.':
    'Z dzienników PostgreSQL, MySQL/MariaDB, SQL Server i MongoDB odczytuje nieudane logowania, zmiany użytkowników, uprawnień i schematu, działania administracyjne, masowe odczyty i podejrzane zapytania.',

  // Linux modules
  'Parses /var/log/audit/audit.log: reassembles multi-record events and maps exec, authentication, account, audit-rule, MAC denial, anomaly, service and watched-file records.':
    'Czyta /var/log/audit/audit.log: składa zdarzenia z wielu wpisów i rozpoznaje uruchomienia programów, logowania, zmiany kont i reguł audytu, odmowy MAC, anomalie, usługi oraz obserwowane pliki.',
  'SSH logins and failures, sudo and su use, console logins and PAM sessions, from the journal or /var/log/auth.log and /var/log/secure.':
    'Udane i nieudane logowania SSH, użycie sudo i su, logowania na konsoli i sesje PAM, z dziennika systemd lub z plików /var/log/auth.log i /var/log/secure.',
  'Container lifecycle, exec and image pulls from the Docker or Podman API event stream, with security posture flags (privileged, host namespaces, engine socket / sensitive mounts, added capabilities).':
    'Uruchamianie i zatrzymywanie kontenerów, polecenia exec i pobieranie obrazów z interfejsu API Dockera lub Podmana. Oznacza ryzykowne ustawienia: tryb uprzywilejowany, przestrzenie nazw komputera, podłączone gniazdo silnika lub wrażliwe katalogi, dodatkowe uprawnienia.',
  'Detects creation, modification and deletion of cron jobs, periodic scripts, anacron jobs, at jobs and systemd timers, and reports cron job runs from the cron log.':
    'Wykrywa tworzenie, zmiany i usuwanie zadań cron, skryptów okresowych, zadań anacron i at oraz timerów systemd. Zgłasza też uruchomienia zadań z dziennika cron.',
  'Assesses whether the host could run eBPF sensors (kernel version, BTF, CAP_BPF/CAP_PERFMON, unprivileged_bpf_disabled, lockdown). Ships no eBPF programs.':
    'Ocenia, czy na komputerze mogłyby działać czujniki eBPF (wersja jądra, BTF, CAP_BPF/CAP_PERFMON, unprivileged_bpf_disabled, lockdown). Sam nie zawiera programów eBPF.',
  'Create / modify / delete / rename / permission and ownership changes in configured directories through native inotify, with recursive watch management.':
    'Tworzenie, zmiany, usuwanie i zmiany nazw plików oraz zmiany uprawnień i właściciela w wybranych katalogach i ich podkatalogach, za pomocą inotify.',
  'Follows the systemd journal (journalctl JSON, persisted cursor) and normalizes service lifecycle, package, polkit, logind, account-management and generic log records.':
    'Na bieżąco czyta dziennik systemd (journalctl) i zamienia na zdarzenia wpisy o usługach, pakietach, polkit, logind, kontach oraz pozostałe.',
  'Kernel log from /dev/kmsg (journal fallback) normalized into OOM kills, segfaults, netfilter LOG, AppArmor/SELinux denials and errors; kernel module load/unload and taint changes.':
    'Dziennik jądra z /dev/kmsg (zapasowo z dziennika systemd): procesy zakończone z braku pamięci, błędy ochrony pamięci, wpisy LOG z netfilter, odmowy AppArmor/SELinux i błędy. Zgłasza też ładowanie i usuwanie modułów jądra oraz zmiany znacznika „tainted”.',
  'TCP connections and TCP/UDP listeners from /proc/net with process attribution, diffed into connection_open/close and listen_start/stop events; DNS queries via systemd-resolved when available.':
    'Połączenia TCP i porty nasłuchujące TCP/UDP z /proc/net wraz z procesem. Zgłasza otwarcie i zamknięcie połączenia oraz początek i koniec nasłuchu, a jeśli to możliwe, także zapytania DNS z systemd-resolved.',
  'Periodic software inventory from dpkg / rpm (for vulnerability matching) and package install, upgrade, downgrade and removal events.':
    'Okresowa lista oprogramowania z dpkg lub rpm (do wyszukiwania podatności) oraz zdarzenia instalacji, aktualizacji, przywrócenia starszej wersji i usunięcia pakietu.',
  'Process start/stop and privilege changes via the netlink process connector, with /proc enrichment and parent information; falls back to auditd exec records or /proc snapshot diffing.':
    'Uruchamianie i kończenie procesów oraz zmiany ich uprawnień przez netlink, z danymi z /proc i procesem nadrzędnym. Zapasowo używa wpisów auditd lub porównuje kolejne stany /proc.',
  'Semantic diffs of /etc/passwd, /etc/group, /etc/shadow metadata, sudoers, sshd_config, PAM, ld.so.preload, authorized_keys, /etc/hosts, hardening sysctls and SELinux/AppArmor state.':
    'Zmiany w /etc/passwd, /etc/group, właściwościach /etc/shadow, sudoers, sshd_config, PAM, ld.so.preload, authorized_keys, /etc/hosts, ustawieniach sysctl ważnych dla bezpieczeństwa oraz w stanie SELinux/AppArmor.',
  'Tails classic syslog files (/var/log/syslog, messages, auth.log, secure, kern.log) with rotation-aware persisted offsets. Fallback for hosts without a systemd journal.':
    'Na bieżąco czyta klasyczne pliki syslog (/var/log/syslog, messages, auth.log, secure, kern.log), także po ich rotacji. Rozwiązanie zapasowe dla komputerów bez dziennika systemd.',
  'Unit state changes (service_start/stop/failed) from systemctl JSON output and persistence-relevant unit file changes (new units, modified ExecStart/User, drop-ins, enable/disable/mask).':
    'Zmiany stanu jednostek systemd (uruchomienie, zatrzymanie, błąd) oraz zmiany ich plików, które mogą służyć do utrwalenia dostępu: nowe jednostki, zmienione ExecStart/User, pliki drop-in, włączenie, wyłączenie i zablokowanie.',

  // Windows modules
  'Local users and group membership with change detection (privileged groups resolved by SID).':
    'Konta lokalne i członkostwo w grupach wraz z ich zmianami (grupy uprzywilejowane rozpoznaje po SID).',
  'Microsoft Defender Antivirus protection state via WMI (MSFT_MpComputerStatus) with protection_disabled detection and periodic status.':
    'Stan ochrony programu antywirusowego Microsoft Defender odczytany przez WMI. Wykrywa wyłączenie ochrony i okresowo zgłasza stan.',
  'Reserved for a real-time ETW consumer (Kernel-Process, Kernel-Network, DNS-Client). Not implemented in this version.':
    'Miejsce na odczyt zdarzeń ETW w czasie rzeczywistym (Kernel-Process, Kernel-Network, DNS-Client). Ta wersja jeszcze tego nie obsługuje.',
  'Windows Event Log channels (Security, System, Application, PowerShell, Defender, Task Scheduler, Firewall, Sysmon, RDP sessions, DNS client) normalized to the ILIOS event vocabulary.':
    'Kanały dziennika zdarzeń Windows (Security, System, Application, PowerShell, Defender, Harmonogram zadań, zapora, Sysmon, sesje RDP, klient DNS) zamieniane na zdarzenia ILIOS.',
  'Native ReadDirectoryChangesW monitoring of persistence- and security-relevant directories (create/modify/delete/rename/attribute and ACL changes).':
    'Obserwuje katalogi ważne dla bezpieczeństwa i autostartu: tworzenie, zmiany, usuwanie i zmiany nazw plików oraz zmiany atrybutów i uprawnień (ACL).',
  'Windows Defender Firewall profile state and rule set with change detection (INetFwPolicy2).': 'Stan profili i reguły zapory Windows Defender wraz z ich zmianami.',
  'TCP/UDP endpoint tables with owning processes; connection and listener change detection with noise controls.':
    'Połączenia i porty TCP/UDP wraz z procesami, do których należą. Wykrywa nowe i zamknięte połączenia oraz zmiany nasłuchu i pomija nieistotny ruch.',
  'Checks PowerShell script block / module logging, transcription and v2 engine presence; reports remediation and posture changes.':
    'Sprawdza, czy PowerShell rejestruje bloki skryptów i moduły, czy tworzy transkrypcje i czy jest dostępny silnik w wersji 2. Podpowiada, co poprawić, i zgłasza zmiany.',
  'Process snapshot and start/stop detection by snapshot diffing, with parent enrichment for process trees.':
    'Lista procesów oraz wykrywanie ich uruchomienia i zakończenia przez porównywanie kolejnych stanów, wraz z procesem nadrzędnym.',
  'RegNotifyChangeKeyValue on persistence- and security-relevant keys with value snapshots (exact added/changed/deleted values, old and new data).':
    'Obserwuje klucze rejestru ważne dla bezpieczeństwa i autostartu. Pokazuje dokładnie, które wartości dodano, zmieniono lub usunięto, ze starymi i nowymi danymi.',
  'Service and driver inventory from the SCM with install/delete/start/stop/configuration change detection.':
    'Lista usług i sterowników oraz wykrywanie ich instalacji, usunięcia, uruchomienia, zatrzymania i zmiany konfiguracji.',
  'Installed software inventory from the Uninstall registry keys with install/uninstall/update detection.':
    'Lista zainstalowanego oprogramowania z kluczy rejestru Uninstall oraz wykrywanie instalacji, odinstalowania i aktualizacji.',
  'Task Scheduler inventory with create/modify/delete detection (actions, triggers, principal).':
    'Lista zadań Harmonogramu zadań oraz wykrywanie ich tworzenia, zmiany i usuwania (działania, wyzwalacze, konto).',

  // server modules
  'Central management server: REST API, agent gRPC, ingestion, incident pipeline, AI, notifications, plugins.':
    'Centralny serwer zarządzania: interfejs REST API, połączenia z agentami, przyjmowanie zdarzeń, incydenty, AI, powiadomienia i wtyczki.',
  'Deterministic YAML detection rules: stateless matches, thresholds, ordered sequences and absence checks.':
    'Reguły wykrywania zapisane w YAML: pojedyncze dopasowania, progi, sekwencje zdarzeń i brak oczekiwanego zdarzenia.',
  'Per-entity baselines: first-seen processes, new login sources, new listening ports, new outbound destinations, unusual login hours and event-volume spikes.':
    'Uczy się, co jest zwykłe dla każdego komputera i konta, i zgłasza odstępstwa: nowe procesy, nowe źródła logowania, nowe porty nasłuchujące, nowe cele połączeń wychodzących, nietypowe godziny logowania i nagły wzrost liczby zdarzeń.',
  'Matches events against indicators: IP, CIDR, domain (with subdomains), URL, SHA-256, process name, file-path glob.':
    'Porównuje zdarzenia ze wskaźnikami: IP, CIDR, domena (z poddomenami), URL, SHA-256, nazwa procesu, wzorzec ścieżki pliku.',
  'Matches software inventory against imported OSV advisories (Debian/Ubuntu, RPM-family and SemVer ordering, CVSS v3/v2 severity).':
    'Porównuje listę oprogramowania z zaimportowanymi biuletynami OSV (wersje pakietów Debian/Ubuntu, RPM i SemVer, ważność według CVSS v3/v2).',
  'Advisory LLM analysis of incidents: classification, investigation, verification, correlation, risk, false-positive, explanation, recommendation, reports.':
    'Pomocnicza analiza incydentów przez model AI: klasyfikacja, badanie, sprawdzenie, powiązania, ryzyko, fałszywe alarmy, wyjaśnienie, zalecenia i raporty.',
  'Chat Completions API (POST /chat/completions) with JSON mode; models via GET /models.': 'Interfejs Chat Completions (POST /chat/completions) z trybem JSON, modele z GET /models.',
  'Messages API (POST /messages, anthropic-version 2026-10-21); models via GET /models.': 'Interfejs Messages (POST /messages, anthropic-version 2026-10-21), modele z GET /models.',
  'OpenAI-compatible; optional settings http_referer / app_title for app attribution.': 'Zgodny z OpenAI. Nieobowiązkowe ustawienia http_referer i app_title wskazują aplikację, która wysyła zapytania.',
  'generateContent API; key sent in the x-goog-api-key header (never in the URL).': 'Interfejs generateContent. Klucz jest wysyłany w nagłówku x-goog-api-key, nigdy w adresie URL.',
  'Native API: POST /api/chat (format=json), models via GET /api/tags.': 'Własny interfejs: POST /api/chat (format=json), modele z GET /api/tags.',
  'OpenAI-compatible local server. JSON mode is off by default (LM Studio documents json_schema only).':
    'Lokalny serwer zgodny z OpenAI. Tryb JSON jest domyślnie wyłączony (LM Studio opisuje tylko json_schema).',
  'OpenAI-compatible server; API key only if the server was started with --api-key.': 'Serwer zgodny z OpenAI. Klucz API jest potrzebny tylko wtedy, gdy serwer uruchomiono z opcją --api-key.',
  'OpenAI-compatible server; API key optional.': 'Serwer zgodny z OpenAI. Klucz API nie jest obowiązkowy.',
  'Any server speaking the OpenAI Chat Completions protocol; base URL required (…/v1). Models via GET /models.':
    'Dowolny serwer zgodny z protokołem OpenAI Chat Completions. Wymaga adresu podstawowego (…/v1). Modele z GET /models.',
  'Admin-defined: endpoint URL, headers, JSON request template with {{model}} {{system}} {{prompt}} {{temperature}} {{max_tokens}} placeholders, JSON pointers for answer text and token usage.':
    'Określany przez administratora: adres URL, nagłówki, szablon zapytania JSON z polami {{model}} {{system}} {{prompt}} {{temperature}} {{max_tokens}} oraz wskaźniki JSON do tekstu odpowiedzi i liczby tokenów.',
  'Posts an embed to a Discord channel through a channel webhook.': 'Wysyła wiadomość na kanał Discord przez webhook tego kanału.',
  'Push message to a self-hosted Gotify server.': 'Wysyła powiadomienie do własnego serwera Gotify.',
  'Sends a message to a Matrix room (Element, …) as a bot user.': 'Wysyła wiadomość do pokoju Matrix (Element, …) jako bot.',
  'Push notification through an ntfy server (ntfy.sh or self-hosted).': 'Wysyła powiadomienie przez serwer ntfy (ntfy.sh lub własny).',
  'Posts a Block Kit message to Slack via an incoming webhook or a bot token (chat.postMessage).': 'Wysyła wiadomość do Slacka przez webhook przychodzący lub token bota (chat.postMessage).',
  'Sends a text + HTML e-mail through an SMTP server.': 'Wysyła e-mail (tekst i HTML) przez serwer SMTP.',
  'Messages from a Telegram bot to a user, group or channel (Bot API sendMessage).': 'Wysyła wiadomości od bota Telegram do użytkownika, grupy lub na kanał.',
  'HTTP request with the notification as JSON (or a custom body) to any endpoint, optionally HMAC-signed.':
    'Wysyła powiadomienie jako zapytanie HTTP w formacie JSON (lub z własną treścią) pod dowolny adres, w razie potrzeby z podpisem HMAC.',

  // settings
  'Bump to accept the current state as the baseline': 'Zwiększ tę liczbę, aby przyjąć obecny stan jako wzorcowy',
  'Text kept for diffs over all files; files beyond it are compared by hash only':
    'Ile tekstu wszystkich plików zachować do pokazywania różnic. Pliki ponad ten limit są porównywane tylko po skrócie',
  'Absolute files/directories under integrity monitoring; %VAR% and ${VAR} are expanded': 'Pełne ścieżki obserwowanych plików i katalogów. Zmienne %VAR% i ${VAR} są rozwijane',
  '0 disables periodic rescans (requires realtime)': '0 wyłącza okresowe sprawdzanie (wymaga obserwowania na bieżąco)',
  'http: http:// or https:// URL': 'http: adres URL http:// lub https://',
  'empty = any 2xx/3xx': 'puste = dowolny kod 2xx/3xx',
  'also emit api_unavailable': 'zgłasza też zdarzenie api_unavailable',
  'process: exact name (.exe optional on Windows)': 'process: dokładna nazwa (w Windows .exe można pominąć)',
  'File globs': 'Wzorce nazw plików',
  'Regex with named groups (parser = regex)': 'Wyrażenie regularne z nazwanymi grupami (parser = regex)',
  Percent: 'Procent',
  'Consecutive samples above the limit before alerting': 'Ile kolejnych pomiarów powyżej progu wywołuje alarm',
  'Clear when below (default limit - 5)': 'Alarm kończy się poniżej tej wartości (domyślnie próg - 5)',
  'Mount point globs': 'Wzorce punktów montowania',
  'Interface name globs': 'Wzorce nazw interfejsów',
  'Log globs; empty = engine defaults': 'Wzorce plików dzienników, puste = domyślne dla danej bazy',
  'Drop records of sshd/sudo/su/login that are not authentication events': 'Pomija wpisy sshd/sudo/su/login, które nie dotyczą logowania',
  'API sockets to try; empty = /var/run/docker.sock, /run/docker.sock, /run/podman/podman.sock, $XDG_RUNTIME_DIR/podman/podman.sock':
    'Gniazda API do sprawdzenia, puste = /var/run/docker.sock, /run/docker.sock, /run/podman/podman.sock, $XDG_RUNTIME_DIR/podman/podman.sock',
  'fallback when there is no journal': 'używane, gdy nie ma dziennika systemd',
  'glob patterns (* and ?) on name or full path': 'wzorce (* i ?) dla nazwy lub pełnej ścieżki',
  'Only these systemd units (empty = all)': 'Tylko te jednostki systemd (puste = wszystkie)',
  'Only these syslog identifiers (empty = all); OR-ed with units': 'Tylko te identyfikatory syslog (puste = wszystkie). Wystarczy, że pasuje identyfikator lub jednostka',
  '0=emerg … 7=debug': '0=emerg … 7=debug',
  'Record domains owned by linux.auth / linux.cron / linux.kernel': 'Rodzaje wpisów, które zbierają moduły linux.auth / linux.cron / linux.kernel',
  '0 disables the periodic status event.': '0 wyłącza okresowe zgłaszanie stanu.',
  'Channels to subscribe to: a channel name, or {name, query (XPath, default *), optional}.': 'Obserwowane kanały: nazwa kanału lub {name, query (XPath, domyślnie *), optional}.',
  'Where to start when no bookmark exists yet.': 'Od czego zacząć, gdy nie ma jeszcze zapisanego miejsca.',
  'Channel:EventID pairs to drop.': 'Pary Kanał:EventID do pominięcia.',
  'Render the localized message (EvtFormatMessage) for unmapped records.': 'Dołącza pełną treść komunikatu Windows do wpisów, których ILIOS nie rozpoznaje.',
  'Emit listen_start for listeners found at start-up.': 'Zgłasza porty nasłuchujące zastane przy uruchomieniu.',
  'Polling interval.': 'Odstęp między sprawdzeniami.',
  'Emit process_start for every process found at start-up.': 'Zgłasza każdy proces zastany przy uruchomieniu.',
  'Report per-logon user service copies (e.g. CDPUserSvc_xxxx).': 'Zgłasza kopie usług tworzone dla zalogowanych użytkowników (np. CDPUserSvc_xxxx).',
  'Leave live install events to System 7045 when that channel is readable.': 'Zostawia zgłaszanie instalacji zdarzeniu System 7045, jeśli ten kanał można odczytać.',
  '0 = inventory only at start.': '0 = lista tylko przy uruchomieniu.',
  'First-seen process': 'Nowy proces',
  'New login source': 'Nowe źródło logowania',
  'New listening port': 'Nowy port nasłuchujący',
  'Live threshold groups / sequence runs / pending absences per rule (LRU-evicted beyond).':
    'Ile grup progów, sekwencji i oczekiwanych zdarzeń śledzić naraz dla jednej reguły. Ponad ten limit usuwane są najdawniej używane.',
  'Ids of built-in rules to disable.': 'Identyfikatory wbudowanych reguł do wyłączenia.',
  'Match packages that report no ecosystem/source by name only.': 'Pakiety bez podanego źródła dopasowuje tylko po nazwie.',
  'Send response_format {type: json_object}. Default: json_object for openai/openrouter/vllm, none otherwise.':
    'Wysyła response_format {type: json_object}. Domyślnie json_object dla openai/openrouter/vllm, dla pozostałych none.',
  'Default: max_completion_tokens for openai, max_tokens otherwise.': 'Domyślnie max_completion_tokens dla openai, dla pozostałych max_tokens.',
  'HTTP-Referer attribution header': 'Nagłówek HTTP-Referer, który wskazuje aplikację',
  'X-OpenRouter-Title attribution header': 'Nagłówek X-OpenRouter-Title, który wskazuje aplikację',
  'Sent as output_config.effort when set.': 'Jeśli podano, wysyłane jako output_config.effort.',
  'Only honoured with an anthropic_version older than 2026-10-21 (newer versions reject temperature).':
    'Działa tylko z anthropic_version starszą niż 2026-10-21 (nowsze wersje odrzucają temperature).',
  'JSON body; placeholders {{model}} {{system}} {{prompt}} {{temperature}} {{max_tokens}} {{messages}}':
    'Treść JSON z polami {{model}} {{system}} {{prompt}} {{temperature}} {{max_tokens}} {{messages}}',

  // state of the server modules
  'disabled by an operator': 'wyłączony w konsoli',
  running: 'działa',
  'running in the server process': 'działa w procesie serwera',
  'AI analysis is disabled in the AI policy': 'analiza AI jest wyłączona w zasadach AI',
  'no usable model is routed for classification or investigation': 'do klasyfikacji ani badania nie przydzielono działającego modelu',
  'analysis route configured': 'przydzielono modele do analizy',
  'no enabled provider of this kind is configured': 'nie ma włączonego dostawcy tego rodzaju',
  'no enabled channel of this kind is configured': 'nie ma włączonego kanału tego rodzaju',
  '{n} provider(s) failed the last connection test: {error}': 'dostawcy, u których ostatni test połączenia się nie powiódł: {n}. {error}',
  '{n} provider(s) passed the last connection test': 'dostawcy z udanym ostatnim testem połączenia: {n}',
  '{n} provider(s) not tested yet': 'dostawcy jeszcze niesprawdzeni: {n}',
  'latest delivery failed on: {channels} ({error})': 'ostatnia wysyłka się nie powiodła, kanały: {channels} ({error})',
  '{n} channel(s), latest deliveries succeeded': 'kanały: {n}, ostatnie wysyłki udane',
  '{n} channel(s) configured, nothing delivered yet': 'kanały: {n}, jeszcze niczego nie wysłano',

  // state of the agent
  'agent revoked': 'unieważniono agenta',
  'superseded by renewal': 'zastąpiony nowszym certyfikatem',

  // what the modules of an agent say about their state: every operating system
  'disabled by configuration': 'wyłączone w ustawieniach modułu',
  'disabled by settings': 'wyłączone w ustawieniach modułu',
  'disabled by settings (watch = false); polling only': 'obserwowanie na bieżąco wyłączone w ustawieniach (watch = false), działa tylko okresowe sprawdzanie',
  'disabled by settings (realtime = false); rescans only': 'obserwowanie na bieżąco wyłączone w ustawieniach (realtime = false), działa tylko okresowe sprawdzanie',
  'disabled by configuration (dns=off)': 'wyłączone w ustawieniach modułu (dns=off)',
  'disabled by settings ({setting})': 'wyłączone w ustawieniach modułu ({setting})',
  'none of the configured paths exists on this host': 'żadna z podanych ścieżek nie istnieje na tym komputerze',
  'no configured path is readable; denied: [{denied}], missing: [{missing}]': 'nie można odczytać żadnej z podanych ścieżek, odmowa: [{denied}], brak: [{missing}]',
  'no configured path readable: {paths}': 'nie można odczytać żadnej z podanych ścieżek: {paths}',
  'unreadable without elevated privileges: {paths}': 'bez uprawnień administratora nie można odczytać: {paths}',
  '{n} path(s) unreadable (e.g. {example})': 'ścieżki, których nie można odczytać: {n} (np. {example})',
  'max_files ({max}) reached; some files are not tracked': 'osiągnięto max_files ({max}), część plików nie jest obserwowana',
  'max_total_bytes ({max}) reached; the text of {n} file(s) is not tracked, they are compared by hash only':
    'osiągnięto max_total_bytes ({max}), pliki porównywane tylko po skrócie: {n}',
  'native watcher unavailable: {error}': 'obserwowanie na bieżąco niedostępne: {error}',
  'watcher unavailable: {error}': 'obserwowanie na bieżąco niedostępne: {error}',
  'only file attributes are compared on Windows; ACL/owner changes come from windows.filesystem':
    'w Windows porównywane są tylko atrybuty plików, zmiany uprawnień i właściciela zgłasza windows.filesystem',
  'no exec bit on Windows: detection by PE/script magic and extension only': 'Windows nie oznacza plików wykonywalnych, dlatego są rozpoznawane po zawartości i rozszerzeniu',
  'no download_dirs configured': 'nie podano katalogów download_dirs',
  'world-readable detection needs ACL inspection on Windows (not implemented in the cross-platform module)':
    'w Windows wykrywanie plików dostępnych dla każdego wymaga sprawdzania ACL, czego ten moduł nie obsługuje',
  'no database logs configured or discovered': 'nie podano ani nie znaleziono dzienników baz danych',
  'configured, but no log file matches yet': 'skonfigurowano, ale żaden plik dziennika jeszcze nie pasuje',
  'no {engine} logs configured or found at the default locations': 'nie podano dzienników {engine} ani nie znaleziono ich w domyślnych miejscach',
  'no check of this type configured': 'nie ustawiono żadnego sprawdzenia tego rodzaju',
  'no checks configured': 'nie ustawiono żadnych sprawdzeń',
  'no log sources configured': 'nie podano plików dzienników',
  'no file matches the configured globs yet': 'żaden plik jeszcze nie pasuje do podanych wzorców',
  'no files match yet for: {names}': 'żaden plik jeszcze nie pasuje, źródła: {names}',
  'Windows has no load average': 'Windows nie podaje średniego obciążenia',
  'the OS reported no mounted disks': 'system nie zgłosił żadnych dysków',
  'the OS reported no per-disk I/O counters for the listed disks; disk I/O rates are omitted': 'system nie podaje liczników pracy tych dysków, dlatego brakuje szybkości odczytu i zapisu',
  'no network interfaces reported': 'system nie zgłosił interfejsów sieciowych',
  'collector task panicked: {error}': 'moduł przerwał działanie z powodu błędu: {error}',

  // Windows
  'policy not enabled: only script blocks PowerShell itself flags as suspicious are logged (4104 warning)':
    'zasada nie jest włączona: PowerShell zapisuje tylko bloki skryptów, które sam uzna za podejrzane (ostrzeżenie 4104)',
  'policy not enabled (no 4103 events)': 'zasada nie jest włączona (brak zdarzeń 4103)',
  "policy 'Turn on PowerShell Transcription' not enabled (optional; transcripts are files, not collected by ILIOS)":
    'zasada „Turn on PowerShell Transcription” nie jest włączona (nieobowiązkowa: transkrypcje to pliki, których ILIOS nie zbiera)',
  "enable 'Turn on PowerShell Script Block Logging' (Computer Configuration > Administrative Templates > Windows Components > Windows PowerShell)":
    'włącz zasadę „Turn on PowerShell Script Block Logging” (Konfiguracja komputera > Szablony administracyjne > Składniki systemu Windows > Windows PowerShell)',
  "enable 'Turn on Module Logging' with module name '*'": 'włącz zasadę „Turn on Module Logging” z nazwą modułu „*”',
  'remove the engine': 'usuń ten silnik',
  'Windows PowerShell 2.0 engine is registered: `powershell -version 2` bypasses script block logging and AMSI':
    'silnik Windows PowerShell 2.0 jest dostępny: `powershell -version 2` omija rejestrowanie bloków skryptów i AMSI',
  'PowerShell 2.0 engine not registered': 'silnik PowerShell 2.0 nie jest dostępny',
  'logging gaps: {names}': 'luki w rejestrowaniu: {names}',
  'channel is disabled': 'kanał jest wyłączony',
  'Sysmon is not installed': 'Sysmon nie jest zainstalowany',
  'Sysmon is not installed ({why})': 'Sysmon nie jest zainstalowany ({why})',
  'channel not found': 'nie ma takiego kanału',
  'channel not found ({why})': 'nie ma takiego kanału ({why})',
  'channel {name} is not configured': 'kanału {name} nie ma w ustawieniach modułu',
  'the channel does not exist on this host (component not installed)': 'tego kanału nie ma na tym komputerze (składnik nie jest zainstalowany)',
  "the channel ACL does not allow this account to read it; run as LocalSystem or add the account to 'Event Log Readers'":
    'to konto nie ma prawa odczytu kanału. Uruchom agenta jako LocalSystem lub dodaj konto do grupy „Event Log Readers”',
  'the channel ACL does not allow this account to read it': 'to konto nie ma prawa odczytu kanału',
  "run as LocalSystem or add the account to 'Event Log Readers'": 'uruchom agenta jako LocalSystem lub dodaj konto do grupy „Event Log Readers”',
  "the Security log requires Administrator/LocalSystem or membership in 'Event Log Readers' (S-1-5-32-573)":
    'dziennik Security może odczytać tylko administrator, LocalSystem lub członek grupy „Event Log Readers” (S-1-5-32-573)',
  'the account is an administrator but the process is not elevated: run the agent as a service (LocalSystem) or from an elevated shell':
    'konto należy do administratorów, ale proces działa bez podwyższonych uprawnień: uruchom agenta jako usługę (LocalSystem) lub z konsoli uruchomionej jako administrator',
  'run the agent as LocalSystem / from an elevated Administrator shell': 'uruchom agenta jako LocalSystem lub z konsoli uruchomionej jako administrator',
  'key does not exist yet': 'klucz jeszcze nie istnieje',
  'creation is detected by retrying': 'jego utworzenie zostanie wykryte przy kolejnej próbie',
  'key does not exist yet; creation is detected by retrying': 'klucz jeszcze nie istnieje, jego utworzenie zostanie wykryte przy kolejnej próbie',
  '{n} of {total} keys not readable by this account': 'klucze, których to konto nie może odczytać: {n} z {total}',
  'none of the configured directories can be watched': 'nie można obserwować żadnego z podanych katalogów',
  '{n} of {total} configured directories can be watched': 'katalogi, które można obserwować: {n} z {total}',
  'directory does not exist ({why})': 'katalog nie istnieje ({why})',
  'directory does not exist': 'katalog nie istnieje',
  'network and device paths are not monitored (the service would sign in to the other computer); this path cannot work and is to be removed from the settings':
    'ścieżki sieciowe i ścieżki urządzeń nie są obserwowane (usługa logowałaby się do innego komputera). Ta ścieżka nie zadziała, usuń ją z ustawień',
  'pid and process name always; image path readable for {n} of {total} owning processes (others need elevation)':
    'PID i nazwa procesu są zawsze, pełna ścieżka programu dla {n} z {total} procesów (pozostałe wymagają uprawnień administratora)',
  '{lines} of {total} command lines and {handles} of {all} process handles readable now (protected processes stay unreadable)':
    'teraz można odczytać wiersze poleceń: {lines} z {total}, uchwyty procesów: {handles} z {all} (procesy chronione pozostają niedostępne)',
  "{lines} of {total} command lines and {handles} of {all} process handles readable now; other users' and protected processes need elevation":
    'teraz można odczytać wiersze poleceń: {lines} z {total}, uchwyty procesów: {handles} z {all}, procesy innych użytkowników i chronione wymagają uprawnień administratora',
  'polling every {n} ms (with or without elevation): connections shorter than the interval are missed; to record every connection use Security 5156 via windows.eventlog (needs the Filtering Platform Connection audit policy and an Administrator/LocalSystem agent) or Sysmon event 3 via windows.eventlog if Sysmon is installed; kernel ETW tracing is not implemented in this version':
    'sprawdzanie co {n} ms (niezależnie od uprawnień): krótsze połączenia są pomijane. Aby zapisywać każde połączenie, użyj w windows.eventlog zdarzenia Security 5156 (wymaga zasady inspekcji Filtering Platform Connection i agenta z uprawnieniami administratora lub LocalSystem) albo zdarzenia 3 programu Sysmon, jeśli jest zainstalowany. Ta wersja nie obsługuje śledzenia ETW',
  'polling every {n} ms (with or without elevation): processes living shorter than the interval are missed; to record every start use Security 4688 via windows.eventlog (needs the Audit Process Creation policy and an Administrator/LocalSystem agent) or Sysmon event 1 via windows.eventlog if Sysmon is installed; kernel ETW tracing is not implemented in this version':
    'sprawdzanie co {n} ms (niezależnie od uprawnień): krócej działające procesy są pomijane. Aby zapisywać każde uruchomienie, użyj w windows.eventlog zdarzenia Security 4688 (wymaga zasady Audit Process Creation i agenta z uprawnieniami administratora lub LocalSystem) albo zdarzenia 1 programu Sysmon, jeśli jest zainstalowany. Ta wersja nie obsługuje śledzenia ETW',
  'protection switches polled every {n} s; a switch turned off and on again between polls is missed (Defender 5001/5004/5007 record them)':
    'przełączniki ochrony sprawdzane co {n} s, wyłączenie i ponowne włączenie między sprawdzeniami jest pomijane (zapisują je zdarzenia Defender 5001/5004/5007)',
  'Microsoft Defender is not installed, disabled or replaced by another antivirus': 'Microsoft Defender nie jest zainstalowany, jest wyłączony lub zastąpił go inny program antywirusowy',
  'polling every {n} s; changes reverted between polls are missed': 'sprawdzanie co {n} s, zmiany cofnięte między sprawdzeniami są pomijane',
  'changes reverted between polls are missed': 'zmiany cofnięte między sprawdzeniami są pomijane',
  'password changes not detectable (user info level 3 not readable)': 'nie można wykryć zmian haseł (brak dostępu do szczegółów kont)',
  'members of {n} groups not readable': 'grupy, których członków nie można odczytać: {n}',
  '{n} rules readable; polling every {interval} s, rules added and removed between polls are missed (the Firewall event channel records them)':
    'odczytane reguły: {n}, sprawdzanie co {interval} s, reguły dodane i usunięte między sprawdzeniami są pomijane (zapisuje je kanał zdarzeń zapory)',
  'polling every {n} s (SCM change notifications not implemented)': 'sprawdzanie co {n} s (powiadomienia SCM o zmianach nie są obsługiwane)',
  'configuration of {n} of {total} services is not readable by this account (needs elevation)':
    'usługi, których konfiguracji to konto nie może odczytać: {n} z {total} (potrzebne są uprawnienia administratora)',
  'services created and deleted between two polls are missed; System 7045 (windows.eventlog) records every SCM install':
    'usługi utworzone i usunięte między sprawdzeniami są pomijane, ale każdą instalację zapisuje zdarzenie System 7045 (windows.eventlog)',
  '{n} tasks readable; {folders} folders and {tasks} tasks not readable by this account (needs elevation)':
    'odczytane zadania: {n}, niedostępne dla tego konta foldery: {folders}, zadania: {tasks} (potrzebne są uprawnienia administratora)',
  'tasks created and deleted between polls are missed (TaskScheduler/Operational 106/141 records them)':
    'zadania utworzone i usunięte między sprawdzeniami są pomijane (zapisują je zdarzenia TaskScheduler/Operational 106/141)',
  '{folders} task folders and {tasks} tasks unreadable without elevation': 'bez uprawnień administratora nie można odczytać folderów zadań: {folders}, zadań: {tasks}',
  "{n} packages from Uninstall keys; Store/MSIX and portable apps are not covered; other users' hives only when loaded":
    'pakiety z kluczy Uninstall: {n}, bez aplikacji ze Sklepu/MSIX i przenośnych, programy innych użytkowników tylko wtedy, gdy są zalogowani',

  // Linux
  'needs root': 'wymaga uprawnień root',
  'kernel auditing is disabled (audit=0 on the kernel command line, or auditctl -e 0)': 'audyt jądra jest wyłączony (audit=0 w parametrach jądra lub auditctl -e 0)',
  'no audit daemon is registered with the kernel (install and start auditd)': 'żadna usługa audytu nie jest połączona z jądrem (zainstaluj i uruchom auditd)',
  'no execve audit rule loaded (e.g. -a always,exit -F arch=b64 -S execve -k exec)': 'nie ma reguły audytu execve (np. -a always,exit -F arch=b64 -S execve -k exec)',
  'execve_events=never: exec records are not emitted by this module': 'execve_events=never: ten moduł nie zgłasza uruchomień programów',
  'no file watch rules loaded (-w <path> -p wa -k <key>)': 'nie ma reguł obserwowania plików (-w <path> -p wa -k <key>)',
  'records are read from the auditd log file; the audit netlink multicast group (AUDIT_NLGRP_READLOG) is not used':
    'wpisy są czytane z pliku dziennika auditd, a nie bezpośrednio z jądra (AUDIT_NLGRP_READLOG)',
  'system journal not readable (needs root or systemd-journal group)': 'nie można odczytać dziennika systemd (potrzebny root lub grupa systemd-journal)',
  'binary /var/log/btmp and /var/log/wtmp records are not parsed; failed console/SSH logins are taken from the log records instead':
    'pliki binarne /var/log/btmp i /var/log/wtmp nie są czytane, nieudane logowania pochodzą z wpisów dziennika',
  'no Docker/Podman API socket found (checked {paths})': 'nie znaleziono gniazda API Dockera ani Podmana (sprawdzono: {paths})',
  'waiting for a container engine: {why}': 'oczekiwanie na silnik kontenerów: {why}',
  'not root: user crontabs in /var/spool/cron are not readable': 'agent nie działa jako root: nie można odczytać zadań cron użytkowników w /var/spool/cron',
  'no at spool directory (at/atd not installed)': 'nie ma katalogu zadań at (at/atd nie jest zainstalowane)',
  'at spool is readable by root only': 'zadania at może odczytać tylko root',
  'systemd is not running': 'systemd nie działa',
  'no journal and no cron log file': 'nie ma dziennika systemd ani pliku dziennika cron',
  'definitions polled every {n}s': 'definicje sprawdzane co {n} s',
  'none of the configured directories exist: {paths}': 'żaden z podanych katalogów nie istnieje: {paths}',
  'inotify watch limit reached; part of the tree is not monitored (raise fs.inotify.max_user_watches)':
    'osiągnięto limit obserwacji inotify, część katalogów nie jest obserwowana (zwiększ fs.inotify.max_user_watches)',
  'not monitored (missing): {paths}': 'nie są obserwowane, bo nie istnieją: {paths}',
  'not present, not monitored: {paths}': 'nie istnieją i nie są obserwowane: {paths}',
  'filesystem-wide fanotify monitoring is not implemented; only configured directory trees are watched':
    'obserwowanie całego systemu plików (fanotify) nie jest obsługiwane, obserwowane są tylko podane katalogi',
  'inotify does not report which process changed a file (use linux.auditd watch rules for that)':
    'inotify nie podaje, który proces zmienił plik (użyj do tego reguł obserwowania w linux.auditd)',
  "not root and not in systemd-journal/adm: only the agent user's own journal is visible":
    'agent nie działa jako root i nie należy do grup systemd-journal/adm: widzi tylko dziennik własnego użytkownika',
  'kernel ring buffer overwritten: {n} records lost': 'bufor jądra został nadpisany, utracone wpisy: {n}',
  'reading kernel records from the journal ({why})': 'wpisy jądra czytane z dziennika systemd ({why})',
  'journal not available': 'dziennik systemd jest niedostępny',
  'kernel log unavailable: {why}': 'dziennik jądra jest niedostępny: {why}',
  '/proc/modules polled every {n}s: a module loaded and unloaded in between is missed':
    '/proc/modules sprawdzane co {n} s: moduł załadowany i usunięty w międzyczasie jest pomijany',
  '/proc/modules not present (kernel without module support)': 'nie ma /proc/modules (jądro bez obsługi modułów)',
  '/proc/sys/kernel/tainted not readable': 'nie można odczytać /proc/sys/kernel/tainted',
  'snapshot diffing every {n}s: connections shorter than the interval can be missed': 'porównywanie stanu co {n} s: krótsze połączenia mogą zostać pominięte',
  'not root: sockets of other users cannot be mapped to processes': 'agent nie działa jako root: połączeń innych użytkowników nie można powiązać z procesami',
  'resolvectl monitor requires root': 'resolvectl monitor wymaga uprawnień root',
  'netlink sock_diag / eBPF connect tracing is not implemented; /proc/net snapshots are diffed instead':
    'śledzenie połączeń przez netlink sock_diag lub eBPF nie jest obsługiwane, porównywany jest stan /proc/net',
  'package database is empty': 'baza pakietów jest pusta',
  'inventory diff when the package database changes (checked every {n}s); the user/process that ran the package manager is not attributed':
    'lista jest porównywana po zmianie bazy pakietów (sprawdzanie co {n} s), bez informacji, kto uruchomił menedżera pakietów',
  'no dpkg or rpm package database found': 'nie znaleziono bazy pakietów dpkg ani rpm',
  'exits detected by /proc diffing every {n}s; short-lived processes\' exits can be missed': 'zakończenie procesu wykrywane przez porównywanie /proc co {n} s, przy krótkich procesach może zostać pominięte',
  'euid changes detected by /proc diffing': 'zmiany euid wykrywane przez porównywanie /proc',
  'parent info from /proc when the parent is still running': 'dane procesu nadrzędnego z /proc, jeśli jeszcze działa',
  'polling /proc every {n}s: short-lived processes can be missed ({why})': 'sprawdzanie /proc co {n} s: krótkie procesy mogą zostać pominięte ({why})',
  'polling /proc every {n}s; short-lived processes can be missed': 'sprawdzanie /proc co {n} s: krótkie procesy mogą zostać pominięte',
  'using auditd exec records + /proc exit detection ({why})': 'uruchomienia z wpisów auditd, zakończenia z /proc ({why})',
  'netlink connector unavailable ({why}); using auditd exec records': 'netlink jest niedostępny ({why}), używane są wpisy auditd',
  '{path} does not exist (changes are reported if it is created)': '{path} nie istnieje (zmiany będą zgłaszane, gdy powstanie)',
  'not root: only readable home directories are checked': 'agent nie działa jako root: sprawdzane są tylko dostępne katalogi domowe',
  'polled every {n}s; the change is reported, not the process that made it': 'sprawdzanie co {n} s, zgłaszana jest zmiana, ale nie proces, który jej dokonał',
  'cannot read {paths} (needs root or group adm)': 'nie można odczytać {paths} (potrzebny root lub grupa adm)',
  'standby: systemd journal present, linux.journald is authoritative': 'w gotowości: jest dziennik systemd, który czyta moduł linux.journald',
  'systemctl not found': 'nie znaleziono polecenia systemctl',
  'systemctl timed out': 'polecenie systemctl nie odpowiedziało na czas',
  'state polled every {n}s: very short-lived runs are only seen by linux.journald': 'stan sprawdzany co {n} s: bardzo krótkie uruchomienia widzi tylko linux.journald',
  "not root: other users' ~/.config/systemd/user may be unreadable": 'agent nie działa jako root: ~/.config/systemd/user innych użytkowników może być niedostępne',
  'netlink process connector is unusable outside the initial PID namespace (container, LXC, systemd-nspawn or WSL2): the kernel reports host PIDs that do not match this /proc':
    'netlink nie działa poza główną przestrzenią PID (kontener, LXC, systemd-nspawn lub WSL2): numery procesów podawane przez jądro nie zgadzają się z tym /proc',
  'assessment only: {summary}': 'tylko ocena: {summary}',

  // general patterns, last
  'polling every {n} s': 'sprawdzanie co {n} s',
  'unreadable: {paths}': 'nie można odczytać: {paths}',
  'none of {paths} exists': 'nie istnieje żaden z plików: {paths}',
  'cannot read {paths}': 'nie można odczytać: {paths}',
  '{name} does not exist': '{name} nie istnieje',
  '{name} is disabled': '{name} jest wyłączony',
};
