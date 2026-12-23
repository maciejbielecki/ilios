import type { Dictionary } from '..';

/** Agents: the list, the page of one agent, adding a computer, install codes. */
export const agents: Dictionary = {
  // one agent: health
  'as of {time}': 'stan: {time}',
  'as of its last report': 'stan z ostatniego zgłoszenia',
  'buffer limit reached': 'bufor się zapełnił',
  'none dropped': 'nic nie utracono',
  Uptime: 'Czas działania',
  'Buffered events': 'Zdarzenia w buforze',
  'Sent events': 'Wysłane zdarzenia',
  'since agent start': 'od uruchomienia agenta',
  'Dropped events': 'Utracone zdarzenia',
  'Agent CPU / RSS': 'Procesor / pamięć agenta',
  'Last agent error:': 'Ostatni błąd agenta:',

  // one agent: host and identity
  Host: 'Komputer',
  Hostname: 'Nazwa komputera',
  'Kernel / build': 'Jądro / kompilacja',
  Architecture: 'Architektura',
  'IP addresses': 'Adresy IP',
  'Machine id': 'Identyfikator komputera',
  Virtualization: 'Wirtualizacja',
  'Remote address': 'Adres połączenia',
  'Agent id': 'Identyfikator agenta',
  Version: 'Wersja',
  Status: 'Stan',
  'Privilege level': 'Poziom uprawnień',
  'Privilege separation': 'Rozdzielenie uprawnień',
  'Separated (unprivileged main + privileged helper)': 'Rozdzielone (proces główny bez uprawnień i pomocniczy z uprawnieniami)',
  'Single process': 'Jeden proces',
  Configuration: 'Konfiguracja',
  'desired v{desired} · applied v{applied}': 'docelowa v{desired} · zastosowana v{applied}',
  pending: 'oczekuje',
  'in sync': 'zgodna',
  Enrolled: 'Dodano',
  'Last hello': 'Ostatnie przedstawienie się',
  'Last seen': 'Ostatni kontakt',
  'Last event': 'Ostatnie zdarzenie',

  // one agent: certificate
  Certificate: 'Certyfikat',
  Serial: 'Numer seryjny',
  'SHA-256 fingerprint': 'Odcisk SHA-256',
  'Valid from': 'Ważny od',
  'Valid until': 'Ważny do',
  expired: 'wygasł',
  Issued: 'Wystawiono',
  'The server did not report certificate information for this agent.': 'Serwer nie podał informacji o certyfikacie tego agenta.',
  'Certificate history': 'Historia certyfikatów',
  'Not before': 'Ważny od',
  'Not after': 'Ważny do',

  // one agent: what it collects
  'What this agent collects': 'Co zbiera ten agent',
  'The agent has not reported any module that produces events yet.': 'Agent nie zgłosił jeszcze żadnego modułu, który tworzy zdarzenia.',
  'This agent is not reporting (last seen {time}): this is what it was collecting when it last reported.':
    'Ten agent nie przysyła danych (ostatni kontakt: {time}). Poniżej widać, co zbierał, gdy zgłosił się ostatnio.',
  'This agent is not reporting: this is what it was collecting when it last reported.':
    'Ten agent nie przysyła danych. Poniżej widać, co zbierał, gdy zgłosił się ostatnio.',
  'Modules of this agent and the kinds of events they produce': 'Moduły tego agenta i rodzaje zdarzeń, które tworzą',
  Module: 'Moduł',
  Produces: 'Tworzy',
  '{n} more module is not drawn.|{n} more modules are not drawn.': [
    'Schemat pomija jeszcze {n} moduł.',
    'Schemat pomija jeszcze {n} moduły.',
    'Schemat pomija jeszcze {n} modułów.',
  ],
  '{n} module produces no events of its own (health and housekeeping).|{n} modules produce no events of their own (health and housekeeping).': [
    '{n} moduł nie tworzy własnych zdarzeń (kontrola stanu i porządkowanie).',
    '{n} moduły nie tworzą własnych zdarzeń (kontrola stanu i porządkowanie).',
    '{n} modułów nie tworzy własnych zdarzeń (kontrola stanu i porządkowanie).',
  ],
  'All of them are on the Modules tab.': 'Wszystkie są na karcie Moduły.',
  'Recent activity': 'Ostatnia aktywność',
  'Events per hour': 'Zdarzenia na godzinę',
  'about {perHour} (before it went silent)': 'około {perHour} (zanim agent zamilkł)',
  'about {perHour}': 'około {perHour}',
  'Latest event per module': 'Ostatnie zdarzenie każdego modułu',

  // one agent: capabilities
  'No module reports': 'Brak zgłoszeń modułów',
  'The agent has not sent a Hello with module manifests yet.': 'Agent nie przesłał jeszcze listy swoich modułów.',
  "Capabilities exactly as reported by the agent's modules on this host. Nothing is reported as supported unless it works here.":
    'Możliwości dokładnie takie, jakie zgłaszają moduły agenta na tym komputerze. Jako dostępne widać tylko to, co naprawdę tu działa.',
  '{problems} of {total} capabilities are limited or unavailable on this host; they are listed first.':
    'Możliwości ograniczone lub niedostępne na tym komputerze: {problems} z {total}. Są na początku listy.',
  'Everything this host reports works as expected.': 'Wszystko, co zgłasza ten komputer, działa prawidłowo.',
  'Filter by status': 'Filtruj według stanu',
  'All {count}': 'Wszystkie {count}',
  'No capability with this status.': 'Brak możliwości o tym stanie.',
  Capability: 'Możliwość',
  Mechanism: 'Sposób działania',
  'Needs privilege': 'Wymaga uprawnień',
  'requires privilege': 'wymaga uprawnień',
  no: 'nie',
  Detail: 'Szczegóły',
  'Not implemented yet': 'Jeszcze nieobsługiwane',

  // one agent: modules and metrics
  Configure: 'Konfiguruj',
  Enabled: 'Włączony',
  Health: 'Stan działania',
  Emitted: 'Utworzone',
  Dropped: 'Utracone',
  Errors: 'Błędy',
  Restarts: 'Ponowne uruchomienia',
  'CPU & memory utilisation (%)': 'Użycie procesora i pamięci (%)',
  'Disk utilisation (%)': 'Zajętość dysków (%)',
  'Network throughput (bytes/s)': 'Przepustowość sieci (bajty/s)',
  'Metrics time range': 'Zakres czasu pomiarów',

  // one agent: configuration in use
  'What this agent actually uses: the server combines the settings for all agents, its system and this agent (version {version}).':
    'Ustawienia, których ten agent naprawdę używa: serwer łączy ustawienia wszystkich agentów, systemu i tego agenta (wersja {version}).',
  'Customise modules for this agent': 'Dostosuj moduły tego agenta',
  'Privacy & agent policy': 'Prywatność i zasady agenta',
  Runtime: 'Działanie agenta',
  'Heartbeat interval': 'Odstęp między sygnałami życia',
  'Batch max events': 'Najwięcej zdarzeń w paczce',
  'Batch max delay': 'Największe opóźnienie paczki',
  'Buffer limit': 'Limit bufora',
  'Collect command lines': 'Zbieraj wiersze poleceń',
  'Collect user names': 'Zbieraj nazwy użytkowników',
  'Collect raw records': 'Zbieraj surowe zapisy',
  'Max field length': 'Największa długość pola',
  'Redaction patterns': 'Wzorce ukrywania danych',
  'No module settings: built-in defaults are in use.': 'Brak ustawień modułów: działają wbudowane ustawienia domyślne.',
  'Source scope': 'Poziom',
  default: 'domyślne',
  'Raw effective configuration': 'Pełna konfiguracja w użyciu (JSON)',

  // one agent: software
  'Search packages…': 'Szukaj pakietów…',
  'No software inventory reported (requires an inventory-capable module).': 'Brak listy oprogramowania (potrzebny jest moduł, który ją tworzy).',
  Package: 'Pakiet',
  Vendor: 'Producent',
  Source: 'Źródło',
  Arch: 'Architektura',
  'First seen': 'Zauważono',

  // one agent: actions
  'Agent revoked': 'Unieważniono agenta',
  'Agent disabled': 'Wyłączono agenta',
  'Agent enabled': 'Włączono agenta',
  'Action failed': 'Działanie się nie powiodło',
  'Agent updated': 'Zmieniono agenta',
  'Agent record deleted': 'Usunięto wpis agenta',
  'Delete failed': 'Nie udało się usunąć',
  Rename: 'Zmień nazwę',
  Move: 'Przenieś',
  Enable: 'Włącz',
  'Disable agent?': 'Wyłączyć agenta?',
  'The agent is blocked from connecting until it is enabled again. Its identity remains valid.':
    'Agent nie połączy się, dopóki go ponownie nie włączysz. Jego tożsamość pozostaje ważna.',
  Disable: 'Wyłącz',
  'Revoke agent identity permanently?': 'Trwale unieważnić tożsamość agenta?',
  'All certificates of this agent are revoked. The agent can never connect again with this identity; re-enrollment creates a new agent. This cannot be undone.':
    'Wszystkie certyfikaty tego agenta zostaną unieważnione. Agent nigdy więcej nie połączy się z tą tożsamością, a ponowne dodanie komputera utworzy nowego agenta. Tego nie można cofnąć.',
  'Revoke permanently': 'Unieważnij trwale',
  Revoke: 'Unieważnij',
  'Delete agent record?': 'Usunąć wpis agenta?',
  'The revoked agent record is removed from the server. Stored events remain subject to retention.':
    'Wpis unieważnionego agenta zniknie z serwera. Zapisane zdarzenia pozostaną do końca czasu przechowywania.',
  Delete: 'Usuń',
  'Delete record': 'Usuń wpis',
  'Rename agent': 'Zmień nazwę agenta',
  'Move agent to another system': 'Przenieś agenta do innego systemu',
  "The agent's effective configuration is recomputed from the new system's module settings.":
    'Konfiguracja agenta zostanie ustalona od nowa na podstawie ustawień modułów nowego systemu.',
  'Target system': 'System docelowy',
  'last seen {time}': 'ostatni kontakt: {time}',
  'Events from this host': 'Zdarzenia z tego komputera',
  "This agent's identity has been revoked. It can no longer connect.": 'Tożsamość tego agenta jest unieważniona. Agent nie może się już połączyć.',
  'This agent is administratively disabled and blocked from connecting.': 'Ten agent został wyłączony w konsoli i nie może się połączyć.',

  // one agent: guide
  'How to read an agent page': 'Jak czytać stronę agenta',
  'An agent is the service on one computer. This page says whether it is connected, what it collects (its modules) and what it has sent lately. If something is off, open the Modules tab: each module says why, and links to where it is changed.':
    'Agent to usługa na jednym komputerze. Ta strona pokazuje, czy agent jest połączony, co zbiera (jego moduły) i co ostatnio przysłał. Jeśli coś nie działa, otwórz kartę Moduły: każdy moduł podaje przyczynę i odsyła do miejsca, w którym można to zmienić.',
  'Where to look': 'Gdzie szukać',
  'Connected?': 'Połączony?',
  'status, last seen': 'stan, ostatni kontakt',
  'Collecting?': 'Zbiera dane?',
  'modules and their state': 'moduły i ich stan',
  'Sending?': 'Wysyła?',
  'events per hour, dropped': 'zdarzenia na godzinę, utracone',
  Capabilities: 'Możliwości',
  'Modules ({count})': 'Moduły ({count})',
  Metrics: 'Pomiary',
  Software: 'Oprogramowanie',

  // computers and their identities
  '{n} older identity of the same computer|{n} older identities of the same computer': [
    '{n} starsza tożsamość tego samego komputera',
    '{n} starsze tożsamości tego samego komputera',
    '{n} starszych tożsamości tego samego komputera',
  ],
  '{n} revoked or disabled identity|{n} revoked or disabled identities': [
    '{n} unieważniona lub wyłączona tożsamość',
    '{n} unieważnione lub wyłączone tożsamości',
    '{n} unieważnionych lub wyłączonych tożsamości',
  ],
  'current agent': 'obecny agent',
  'no active agent': 'brak aktywnego agenta',
  // after "milczy" and before "temu"
  '{n} minute|{n} minutes': ['{n} minutę', '{n} minuty', '{n} minut'],
  '{n} hour|{n} hours': ['{n} godzinę', '{n} godziny', '{n} godzin'],
  '{n} day|{n} days': ['{n} dzień', '{n} dni', '{n} dni'],
  '{name} has never reported.': 'Komputer {name} jeszcze nigdy się nie zgłosił.',
  '{name} has been silent for {n} minute.|{name} has been silent for {n} minutes.': [
    'Komputer {name} milczy od {n} minuty.',
    'Komputer {name} milczy od {n} minut.',
    'Komputer {name} milczy od {n} minut.',
  ],
  '{name} has been silent for {n} hour.|{name} has been silent for {n} hours.': [
    'Komputer {name} milczy od {n} godziny.',
    'Komputer {name} milczy od {n} godzin.',
    'Komputer {name} milczy od {n} godzin.',
  ],
  '{name} has been silent for {n} day.|{name} has been silent for {n} days.': [
    'Komputer {name} milczy od {n} dnia.',
    'Komputer {name} milczy od {n} dni.',
    'Komputer {name} milczy od {n} dni.',
  ],
  '{reporting} of {total} agents is reporting.': 'Dane przysyła {reporting} z {total} agentów.',
  '{reporting} of {total} agents are reporting.': 'Dane przysyła {reporting} z {total} agentów.',
  'No active agent yet.': 'Nie ma jeszcze aktywnego agenta.',
  '{n} more is silent.|{n} more are silent.': ['Milczy jeszcze {n}.', 'Milczą jeszcze {n}.', 'Milczy jeszcze {n}.'],
  '{n} computer that is often switched off is not connected now.|{n} computers that are often switched off are not connected now.': [
    '{n} często wyłączany komputer nie jest teraz połączony.',
    '{n} często wyłączane komputery nie są teraz połączone.',
    '{n} często wyłączanych komputerów nie jest teraz połączonych.',
  ],

  // preview
  'last event {time}': 'ostatnie zdarzenie: {time}',
  'The agent has not reported modules that produce events yet.': 'Agent nie zgłosił jeszcze modułów, które tworzą zdarzenia.',
  'Open the agent page': 'Otwórz stronę agenta',

  // list
  'Select an agent to see what it collects, when it last reported and the way to its page.':
    'Wybierz agenta, aby zobaczyć, co zbiera i kiedy ostatnio się zgłosił, oraz przejść do jego strony.',
  Computers: 'Komputery',
  Reporting: 'Przysyłają dane',
  Silent: 'Milczą',
  'Often off, not connected': 'Często wyłączane, niepołączone',
  'Reporting: {reporting} of {total} agents.': 'Agenty, które przysyłają dane: {reporting} z {total}.',
  'Search name, hostname, IP…': 'Szukaj nazwy, komputera, IP…',
  Connection: 'Połączenie',
  'Online & offline': 'Połączone i niepołączone',
  'Any status': 'Dowolny stan',
  'agent|Active': 'Aktywny',
  'Show every identity of re-enrolled computers': 'Pokaż wszystkie tożsamości komputerów dodanych ponownie',
  'No agents enrolled': 'Brak agentów',
  '<a>Add your first computer</a>: choose Windows or Linux, install the agent there and paste one code.':
    '<a>Dodaj pierwszy komputer</a>: wybierz Windows lub Linux, zainstaluj tam agenta i wklej jeden kod.',
  'No agent has enrolled with this server yet.': 'Do tego serwera nie dodano jeszcze żadnego agenta.',
  'No agent matches the filters.': 'Żaden agent nie pasuje do filtrów.',
  'Select {name}': 'Zaznacz: {name}',
  'Select all agents on this page': 'Zaznacz wszystkie agenty na tej stronie',
  State: 'Stan',
  Identities: 'Tożsamości',
  'revoked identity': 'unieważniona tożsamość',
  'disabled identity': 'wyłączona tożsamość',
  'older identity of the same computer': 'starsza tożsamość tego samego komputera',
  Privilege: 'Uprawnienia',
  Config: 'Konfiguracja',
  '{n} computer on this page|{n} computers on this page': ['{n} komputer na tej stronie', '{n} komputery na tej stronie', '{n} komputerów na tej stronie'],
  '{n} computer|{n} computers': ['{n} komputer', '{n} komputery', '{n} komputerów'],
  '{n} agent identity|{n} agent identities': ['{n} tożsamość agenta', '{n} tożsamości agentów', '{n} tożsamości agentów'],
  'Search and filters look through all agents. Sorting works within this page.':
    'Wyszukiwanie i filtry obejmują wszystkie agenty. Sortowanie działa w obrębie tej strony.',
  'The Windows and Linux hosts that report to this server': 'Komputery z systemem Windows i Linux, które przysyłają dane do tego serwera',
  'Add computer': 'Dodaj komputer',
  'How agents work': 'Jak działają agenty',
  'An agent is a small service on one computer. It collects events with its modules and sends them to this server; the server never connects into the host. A computer that is enrolled again gets a new agent identity. The list shows each computer once, with its current agent; its older identities are counted next to it, and “Show every identity” lists them all.':
    'Agent to mała usługa na jednym komputerze. Zbiera zdarzenia za pomocą modułów i wysyła je do tego serwera, a serwer nigdy sam nie łączy się z komputerem. Komputer dodany ponownie otrzymuje nową tożsamość agenta. Lista pokazuje każdy komputer raz, z obecnym agentem. Obok widać liczbę starszych tożsamości, a opcja „Pokaż wszystkie tożsamości” wyświetla je wszystkie.',
  'From a computer to this server': 'Z komputera do tego serwera',
  Computer: 'Komputer',
  'Windows or Linux': 'Windows lub Linux',
  'one service, one identity': 'jedna usługa, jedna tożsamość',
  'what it collects': 'co zbiera',
  'This server': 'Ten serwer',
  'stores events, runs rules': 'zapisuje zdarzenia, stosuje reguły',
  'Install codes': 'Kody instalacyjne',

  // several agents at once
  'Selected agents this does not apply to are left out.': 'Zaznaczone agenty, których to nie dotyczy, zostaną pominięte.',
  'Move to a system…': 'Przenieś do systemu…',
  'Disable…': 'Wyłącz…',
  'Revoke…': 'Unieważnij…',
  'Move agents: {count}': 'Przenieś agenty: {count}',
  'The agents take over the module settings of this system.': 'Agenty przejmą ustawienia modułów tego systemu.',
  'Disable agents: {count}': 'Wyłącz agenty: {count}',
  'These agents cannot connect until you enable them again. Meanwhile ILIOS does not watch these computers.':
    'Te agenty nie połączą się, dopóki ich ponownie nie włączysz. Do tego czasu ILIOS nie obserwuje tych komputerów.',
  'Revoke agents: {count}': 'Unieważnij agenty: {count}',
  'These agents can never connect again with their present identity. To watch the computers again you have to add each of them anew. This cannot be undone.':
    'Te agenty nigdy więcej nie połączą się z obecną tożsamością. Aby znów obserwować te komputery, trzeba dodać każdy z nich od nowa. Tego nie można cofnąć.',

  // what an agent collects, in short
  collecting: 'zbiera dane',
  degraded: 'działa częściowo',
  failing: 'nie działa',
  'module|off': 'wyłączony',
  'collecting when last reported': 'przy ostatnim zgłoszeniu zbierał dane',
  'degraded when last reported': 'przy ostatnim zgłoszeniu działał częściowo',
  'failing when last reported': 'przy ostatnim zgłoszeniu nie działał',
  '{live} of {n} source on|{live} of {n} sources on': ['działa {live} z {n} źródła', 'działa {live} z {n} źródeł', 'działa {live} z {n} źródeł'],
  'no source on': 'żadne źródło nie działa',
  '{name}’s identity is revoked: it can no longer connect.': 'Tożsamość komputera {name} jest unieważniona: nie może się już połączyć.',
  '{name} is disabled: it is blocked from connecting until you enable it.': 'Komputer {name} jest wyłączony w konsoli: nie połączy się, dopóki go nie włączysz.',
  'It has not reported its modules yet.': 'Nie zgłosił jeszcze swoich modułów.',
  '{bad} of {total} modules need a look.': 'Moduły, które wymagają uwagi: {bad} z {total}.',
  'All modules that are on work; {n} is off.|All modules that are on work; {n} are off.': [
    'Wszystkie włączone moduły działają, {n} jest wyłączony.',
    'Wszystkie włączone moduły działają, {n} są wyłączone.',
    'Wszystkie włączone moduły działają, {n} jest wyłączonych.',
  ],
  'All {total} modules work.': 'Wszystkie moduły działają ({total}).',
  'That is nothing unusual: this computer is marked as often switched off.': 'To nic niezwykłego: ten komputer jest oznaczony jako często wyłączany.',
  'Check that the computer is on and the agent service is running.': 'Sprawdź, czy komputer jest włączony i czy usługa agenta działa.',
  '{name} is reporting.': 'Komputer {name} przysyła dane.',

  // adding a computer: progress
  Choose: 'Wybór',
  'the last code no longer works': 'ostatni kod już nie działa',
  'install code created': 'utworzono kod instalacyjny',
  'Windows or Linux, and how many': 'Windows lub Linux i liczba komputerów',
  'Create another install code to continue.': 'Aby kontynuować, utwórz nowy kod instalacyjny.',
  'Say what kind of computer it is and where it belongs, then create the install code.':
    'Podaj, jaki to komputer i do którego systemu należy, a potem utwórz kod instalacyjny.',
  'Install the agent': 'Instalacja agenta',
  'on the computer': 'na komputerze',
  'Follow the steps below on the computer.': 'Wykonaj na komputerze poniższe kroki.',
  'Computer connects': 'Połączenie komputera',
  'appears here by itself': 'pojawi się tu samo',
  'Install the agent on the other computers in the same way.': 'Zainstaluj agenta w ten sam sposób na pozostałych komputerach.',
  connected: 'połączony',
  'not connected yet': 'jeszcze niepołączony',
  '{connected} of {total} connected': 'połączone: {connected} z {total}',
  'All {total} computers are connected and report to this server.': 'Wszystkie komputery ({total}) są połączone i przysyłają dane do tego serwera.',
  'Connected: {name} is reporting to this server.': 'Połączono: komputer {name} przysyła dane do tego serwera.',
  'Connected: the computer is reporting to this server.': 'Połączono: komputer przysyła dane do tego serwera.',
  '{connected} of {total} computers are connected; create another code for the others.':
    'Połączone komputery: {connected} z {total}. Dla pozostałych utwórz nowy kod.',
  'No computer can connect with it any more; create another code.': 'Żaden komputer już się nim nie połączy. Utwórz nowy kod.',
  '{connected} of {total} computers are connected. Install the agent on the others.':
    'Połączone komputery: {connected} z {total}. Zainstaluj agenta na pozostałych.',
  'Waiting for the computer to connect. Follow the steps below on the computer.': 'Oczekiwanie na połączenie komputera. Wykonaj na nim poniższe kroki.',
  'Three steps: choose the kind of computer, install the agent there, and watch it appear here.':
    'Trzy kroki: wybierz rodzaj komputera, zainstaluj na nim agenta i poczekaj, aż pojawi się tutaj.',
  'Valid for {validity} (until {time}), for {n} computer.|Valid for {validity} (until {time}), for up to {n} computers.': [
    'Ważny przez {validity} (do: {time}), dla {n} komputera.',
    'Ważny przez {validity} (do: {time}), najwyżej dla {n} komputerów.',
    'Ważny przez {validity} (do: {time}), najwyżej dla {n} komputerów.',
  ],
  'Valid until {time}, for {n} computer.|Valid until {time}, for up to {n} computers.': [
    'Ważny do: {time}, dla {n} komputera.',
    'Ważny do: {time}, najwyżej dla {n} komputerów.',
    'Ważny do: {time}, najwyżej dla {n} komputerów.',
  ],
  'This install code was revoked.': 'Ten kod instalacyjny został unieważniony.',
  'This install code has expired.': 'Ten kod instalacyjny wygasł.',
  'This install code has been used up.': 'Ten kod instalacyjny został wykorzystany.',
  'No longer waiting for a computer.': 'Nie czekamy już na komputer.',
  'No computer can connect with it any more.': 'Żaden komputer już się nim nie połączy.',
  'Create another code': 'Utwórz nowy kod',
  'Connected computers': 'Połączone komputery',
  'All computers are connected.': 'Wszystkie komputery są połączone.',
  'Connected: {name}': 'Połączono komputer {name}',
  'Connected: the computer': 'Połączono komputer',
  'Open {name}': 'Otwórz: {name}',
  'Open agent {id}': 'Otwórz agenta {id}',
  'Open the list of agents': 'Otwórz listę agentów',
  'Waiting for the other computers.': 'Oczekiwanie na pozostałe komputery.',
  'No computer has connected yet.': 'Żaden komputer jeszcze się nie połączył.',
  'This page updates by itself, usually within a minute after the installation.': 'Ta strona odświeża się sama, zwykle w ciągu minuty od instalacji.',
  'Nothing happening? If Setup showed an error, the reason is in <file>C:\\ProgramData\\ILIOS\\setup-error.txt</file> on the computer. Otherwise run <command>& "$env:ProgramFiles\\ILIOS\\ilios-agent.exe" status</command> there in PowerShell as administrator.':
    'Nic się nie dzieje? Jeśli instalator pokazał błąd, przyczyna jest na komputerze w pliku <file>C:\\ProgramData\\ILIOS\\setup-error.txt</file>. W przeciwnym razie uruchom tam w PowerShell jako administrator polecenie <command>& "$env:ProgramFiles\\ILIOS\\ilios-agent.exe" status</command>.',
  'Nothing happening? Run <command>sudo ilios-agent status</command> on the computer: it says whether it can reach this server.':
    'Nic się nie dzieje? Uruchom na komputerze polecenie <command>sudo ilios-agent status</command>: pokaże, czy komputer może połączyć się z tym serwerem.',
  'Connected last:': 'Ostatnio połączone:',
  '(done)': '(gotowe)',

  // adding a computer: form
  'Setup wizard, one code to paste.': 'Instalator i jeden kod do wklejenia.',
  'Package or script, with systemd.': 'Pakiet lub skrypt, z systemd.',
  'What kind of computer is it?': 'Jaki to komputer?',
  'Install code created': 'Utworzono kod instalacyjny',
  'How adding a computer works': 'Jak działa dodawanie komputera',
  'How it works': 'Jak to działa',
  'Choose Windows or Linux and the system the computer belongs to.': 'Wybierz Windows lub Linux oraz system, do którego należy komputer.',
  'Install the agent on the computer and give it the install code.': 'Zainstaluj na komputerze agenta i podaj mu kod instalacyjny.',
  'The computer connects by itself and appears in the Agents list, usually within a minute.':
    'Komputer połączy się sam i pojawi się na liście agentów, zwykle w ciągu minuty.',
  'Security details': 'Szczegóły bezpieczeństwa',
  'The code carries the server address, the fingerprint of the server’s certificate authority (CA) and a secret that works only for the chosen number of computers and time.':
    'Kod zawiera adres serwera, odcisk jego urzędu certyfikacji (CA) i tajny klucz, który działa tylko dla wybranej liczby komputerów i przez wybrany czas.',
  'The agent checks the server against that pinned CA, generates its private key on the computer and sends only a certificate signing request (CSR).':
    'Agent sprawdza serwer na podstawie tego odcisku CA, tworzy na komputerze swój klucz prywatny i wysyła tylko prośbę o podpisanie certyfikatu (CSR).',
  'The server answers with a client certificate bound to a new agent identity. The private key never leaves the computer.':
    'Serwer odpowiada certyfikatem klienta przypisanym do nowej tożsamości agenta. Klucz prywatny nigdy nie opuszcza komputera.',
  'Install the ILIOS agent on a Windows or Linux computer so that it reports to this server.':
    'Zainstaluj agenta ILIOS na komputerze z systemem Windows lub Linux, aby przysyłał dane do tego serwera.',
  'What adding a computer does': 'Co się dzieje po dodaniu komputera',
  'A service (the agent) is installed on the computer and starts by itself. It connects out to this server on the agent port (8444 unless your administrator changed it) and sends events. Nothing on the computer listens for connections from the network.':
    'Na komputerze powstaje usługa (agent), która uruchamia się sama. Łączy się z tym serwerem przez port agentów (8444, chyba że zmienił go Twój administrator) i wysyła zdarzenia. Nic na komputerze nie czeka na połączenia z sieci.',
  'Steps to add a computer': 'Kroki dodawania komputera',
  'What do you want to add?': 'Co chcesz dodać?',
  '{os}, for {system}, valid {hours} h|{os}, for {system}, valid {hours} h, up to {n} computers': [
    '{os}, system: {system}, ważność: {hours} godz., {n} komputer',
    '{os}, system: {system}, ważność: {hours} godz., najwyżej {n} komputery',
    '{os}, system: {system}, ważność: {hours} godz., najwyżej {n} komputerów',
  ],
  'the chosen system': 'wybrany system',
  'The code is shown only once. Whoever has it can add a computer to this server, so do not publish it.':
    'Kod widać tylko raz. Każdy, kto go ma, może dodać komputer do tego serwera, dlatego nie udostępniaj go publicznie.',
  'Wait until it connects': 'Poczekaj na połączenie',
  'Number of computers': 'Liczba komputerów',
  'Enter a number from 1 to {max}.': 'Wpisz liczbę od 1 do {max}.',
  'One code works for all of them. With more than one, you also get the command for an installation without questions.':
    'Jeden kod działa dla wszystkich. Przy więcej niż jednym dostaniesz też polecenie do instalacji bez pytań.',
  // the word itself is explained in a tooltip
  'A <term/> is a group of computers that belong together, for example one application or one site.':
    '<term/> to grupa komputerów, które tworzą całość, na przykład jedna aplikacja lub jedna lokalizacja.',
  'first word of a sentence|system': 'System',
  'A group of computers that belong together, for example one application or one site. Events and incidents are grouped by system.':
    'Grupa komputerów, które tworzą całość, na przykład jedna aplikacja lub jedna lokalizacja. Zdarzenia i incydenty są pogrupowane według systemów.',
  'Choose a system': 'Wybierz system',
  '＋ Create a new system…': '＋ Utwórz nowy system…',
  'New system name': 'Nazwa nowego systemu',
  'For example “Web shop” or “Office network”. You can add more details later.':
    'Na przykład „Sklep internetowy” lub „Sieć biurowa”. Szczegóły możesz dodać później.',
  Environment: 'Środowisko',
  'A label for the Systems list and its filter. You can change it later.': 'Oznaczenie na liście systemów i w jej filtrze. Możesz je później zmienić.',
  Options: 'Opcje',
  'Valid for (hours)': 'Ważność (w godzinach)',
  'After this the code stops working. Allow more time for many computers: 168 hours are 7 days. Left empty, the lifetime from the settings applies (24 hours, unless somebody changed it).':
    'Po tym czasie kod przestaje działać. Przy wielu komputerach ustaw dłuższy czas: 168 godzin to 7 dni. Puste pole oznacza czas z ustawień (24 godziny, o ile nikt go nie zmienił).',
  Label: 'Etykieta',
  'Optional note to recognise this code later, for example the computer’s name.':
    'Notatka, dzięki której rozpoznasz później ten kod, na przykład nazwa komputera. Nieobowiązkowa.',
  'Create install code': 'Utwórz kod instalacyjny',
  'Choose Windows or Linux first.': 'Najpierw wybierz Windows lub Linux.',

  // install codes
  'Install code revoked': 'Unieważniono kod instalacyjny',
  'Revoke failed': 'Nie udało się unieważnić',
  'Show expired and used ({count})': 'Pokaż wygasłe i wykorzystane ({count})',
  'No install codes yet. Use “Add computer” to create one.': 'Nie ma jeszcze kodów instalacyjnych. Utworzysz je przyciskiem „Dodaj komputer”.',
  'No active install codes.': 'Brak aktywnych kodów instalacyjnych.',
  '(no label)': '(bez etykiety)',
  Prefix: 'Początek kodu',
  Uses: 'Użycia',
  Expires: 'Wygasa',
  Created: 'Utworzono',
  Actions: 'Działania',
  'Revoke install code "{name}"?': 'Unieważnić kod instalacyjny „{name}”?',
  'Computers that are already connected stay connected. The code can no longer be used to add a computer.':
    'Komputery, które są już połączone, pozostaną połączone. Tym kodem nie będzie można dodać kolejnego komputera.',
  Expired: 'Wygasł',
  'Used up': 'Wykorzystany',
  'install code|Active': 'Aktywny',

  // installation steps
  'Code copied': 'Skopiowano kod',
  'Copy code': 'Kopiuj kod',
  'Save code as bundle.txt': 'Zapisz kod jako bundle.txt',
  'The browser did not allow copying. Select the code below and press Ctrl+C.': 'Przeglądarka nie pozwoliła na kopiowanie. Zaznacz kod poniżej i naciśnij Ctrl+C.',
  'The file comes from the same release as this server, version {version}. If the link does not open, take the file from where you got the server.':
    'Plik pochodzi z tego samego wydania co ten serwer, wersja {version}. Jeśli odnośnik się nie otwiera, pobierz plik stamtąd, skąd pochodzi serwer.',
  'On the computer, download {fileLink} and open it. Windows warns that the publisher is unknown, because the file is not signed; choose to run it.':
    'Pobierz na komputerze plik {fileLink} i otwórz go. Windows ostrzeże, że wydawca jest nieznany, ponieważ plik nie jest podpisany. Wybierz uruchomienie.',
  'Copy this code. Setup calls it the enrollment bundle.': 'Skopiuj ten kod. W instalatorze nazywa się „enrollment bundle”.',
  'Paste it into Setup on the page “Connect this computer to ILIOS”, then finish Setup.':
    'Wklej go w instalatorze na stronie „Connect this computer to ILIOS” i dokończ instalację.',
  'For a deployment tool (Group Policy, Intune, PDQ) or a remote session. Put {fileLink} and the code, saved as <span>bundle.txt</span>, where every computer can read them, and run this as administrator:':
    'Do narzędzi wdrożeniowych (zasady grupy, Intune, PDQ) lub sesji zdalnej. Umieść plik {fileLink} oraz kod zapisany jako <span>bundle.txt</span> w miejscu, które może odczytać każdy komputer, i uruchom jako administrator:',
  'Repeating the command is safe: a computer that is connected already stays as it is. Delete bundle.txt when all computers are connected.':
    'Polecenie można bezpiecznie powtórzyć: komputer, który jest już połączony, pozostanie bez zmian. Gdy wszystkie komputery się połączą, usuń plik bundle.txt.',
  'By hand, with the setup wizard': 'Ręcznie, za pomocą instalatora',
  'On each computer open {fileLink} and paste the code on the page “Connect this computer to ILIOS”.':
    'Na każdym komputerze otwórz plik {fileLink} i wklej kod na stronie „Connect this computer to ILIOS”.',
  'Without the wizard, for many computers': 'Bez instalatora, dla wielu komputerów',
  'With a PowerShell script': 'Za pomocą skryptu PowerShell',
  'Unzip {fileLink}, open PowerShell 7 as administrator in the folder {folder}, put <span>bundle.txt</span> there and run:':
    'Rozpakuj plik {fileLink}, otwórz PowerShell 7 jako administrator w folderze {folder}, umieść tam <span>bundle.txt</span> i uruchom:',
  'The agent is installed already, only connect it': 'Agent jest już zainstalowany, wystarczy go połączyć',
  'Run in PowerShell as administrator on the computer:': 'Uruchom na komputerze w PowerShell jako administrator:',
  'Copy the file for the computer to it: {deb} for Debian and Ubuntu, {rpm} for Fedora, Red Hat and similar systems.':
    'Skopiuj na komputer właściwy plik: {deb} dla systemów Debian i Ubuntu, {rpm} dla systemów Fedora, Red Hat i podobnych.',
  'Install it, in the folder where the file is. On Debian and Ubuntu:': 'Zainstaluj go w folderze, w którym jest plik. Debian i Ubuntu:',
  'On Fedora, Red Hat and similar systems:': 'Fedora, Red Hat i podobne systemy:',
  'Connect the computer to this server:': 'Połącz komputer z tym serwerem:',
  'With the install script, for other distributions with systemd': 'Za pomocą skryptu instalacyjnego, dla innych dystrybucji z systemd',
  'Download {fileLink}, save the code as <span>bundle.txt</span> in the same folder and run:':
    'Pobierz plik {fileLink}, zapisz kod jako <span>bundle.txt</span> w tym samym folderze i uruchom:',
  'Only the code': 'Tylko kod',

  // often switched off
  'Marked as often switched off': 'Oznaczono jako często wyłączany',
  'No notification is sent when this computer goes offline.': 'Gdy ten komputer się rozłączy, ILIOS nie wyśle powiadomienia.',
  'No longer marked as often switched off': 'Usunięto oznaczenie „często wyłączany”',
  'A notification is sent again when this computer goes offline.': 'Gdy ten komputer się rozłączy, ILIOS znów wyśle powiadomienie.',
  'Could not save': 'Nie udało się zapisać',
  'Often switched off (for example a laptop)': 'Często wyłączany (na przykład laptop)',
  'When on, no notification is sent when this computer goes offline or comes back. Events are still collected and checked whenever it is on.':
    'Po włączeniu tej opcji ILIOS nie wysyła powiadomień, gdy ten komputer się rozłączy lub wróci. Gdy komputer działa, zdarzenia są nadal zbierane i sprawdzane.',
  'Is this computer often switched off, for example a laptop? Then nobody needs a notification each time.':
    'Czy ten komputer jest często wyłączany, na przykład laptop? Wtedy powiadomienie za każdym razem nie jest potrzebne.',
  'Mark as often switched off': 'Oznacz jako często wyłączany',
  'System {id}': 'System {id}',
};
