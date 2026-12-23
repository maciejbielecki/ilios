import type { Dictionary } from '..';

/** Signing in: passkeys, the login provider, second factors, and their settings. */
export const login: Dictionary = {
  // sign-in page
  'Sign in with {provider}': 'Zaloguj się przez: {provider}',
  'Sign in with a passkey': 'Zaloguj się kluczem dostępu',
  'Use a passkey': 'Użyj klucza dostępu',
  'Recovery code': 'Kod odzyskiwania',
  'Use your passkey, or enter the code from your authenticator app or one of your recovery codes.': 'Użyj klucza dostępu albo wpisz kod z aplikacji uwierzytelniającej lub jeden z kodów odzyskiwania.',
  'Use your passkey, or enter one of your recovery codes.': 'Użyj klucza dostępu albo wpisz jeden z kodów odzyskiwania.',
  'Enter one of your recovery codes.': 'Wpisz jeden z kodów odzyskiwania.',
  'Your account has a passkey, but this browser cannot use passkeys. Use another browser or a code.': 'To konto ma klucz dostępu, ale ta przeglądarka ich nie obsługuje. Użyj innej przeglądarki albo kodu.',
  'The sign-in took too long. Start again.': 'Logowanie trwało zbyt długo. Zacznij od nowa.',
  'This account signs in through the login provider, not with a password.': 'To konto loguje się przez dostawcę logowania, a nie hasłem.',
  'Your account is not linked with the login provider.': 'Twoje konto nie jest połączone z dostawcą logowania.',

  // passkeys in the browser
  'The browser refuses passkeys here because it does not trust the certificate of this server. Make this computer trust the server first, then open the console again.': 'Przeglądarka nie pozwala tu używać kluczy dostępu, bo nie ufa certyfikatowi tego serwera. Najpierw spraw, by ten komputer ufał serwerowi, a potem otwórz konsolę ponownie.',
  'No passkey was used: the question was cancelled or took too long. If the browser asked nothing at all, it may not trust the certificate of this server.': 'Nie użyto klucza dostępu: pytanie anulowano albo minął czas. Jeśli przeglądarka o nic nie zapytała, być może nie ufa certyfikatowi tego serwera.',
  'This device already has a passkey for your account. You can use it to sign in.': 'To urządzenie ma już klucz dostępu do Twojego konta. Możesz się nim logować.',
  'Passkeys of this server work only at the address {host}, but this page was opened as {here}. Open ILIOS under that address, or ask an administrator to correct the web address in the settings.': 'Klucze dostępu tego serwera działają tylko pod adresem {host}, a tę stronę otwarto jako {here}. Otwórz ILIOS pod tamtym adresem albo poproś administratora o poprawienie adresu konsoli w ustawieniach.',
  'Passkeys work only under the web address that is set for ILIOS, but this page was opened as {here}.': 'Klucze dostępu działają tylko pod adresem ustawionym dla ILIOS, a tę stronę otwarto jako {here}.',
  'This device cannot keep a passkey protected by a PIN, fingerprint or face check. Set up a screen lock, or use a phone or a security key.': 'To urządzenie nie może przechować klucza dostępu chronionego kodem PIN, odciskiem palca lub twarzą. Ustaw blokadę ekranu albo użyj telefonu lub klucza sprzętowego.',
  'The browser could not use a passkey: {why}': 'Przeglądarka nie mogła użyć klucza dostępu: {why}',
  'This browser cannot use passkeys. Update it, or use another one.': 'Ta przeglądarka nie obsługuje kluczy dostępu. Zaktualizuj ją albo użyj innej.',

  // the way back from the login provider
  'The server gave no usable address of the login provider.': 'Serwer nie podał poprawnego adresu dostawcy logowania.',
  'You cancelled, or the login provider refused the sign-in.': 'Logowanie anulowano albo dostawca logowania go odmówił.',
  'The sign-in took too long or was started in another browser. Try again.': 'Logowanie trwało zbyt długo albo zaczęto je w innej przeglądarce. Spróbuj ponownie.',
  'ILIOS could not accept the answer of the login provider. Try again. If it happens again, an administrator finds the reason in the audit log.': 'ILIOS nie mógł przyjąć odpowiedzi dostawcy logowania. Spróbuj ponownie. Jeśli to się powtórzy, administrator znajdzie przyczynę w dzienniku audytu.',
  'The login provider does not answer. Try again later or use your password.': 'Dostawca logowania nie odpowiada. Spróbuj później albo użyj hasła.',
  'Sign-in through a login provider is not set up on this server.': 'Na tym serwerze nie ustawiono logowania przez dostawcę.',
  'There is no ILIOS account for you. Ask an administrator. If you have an account with a password, sign in with it and link it on your profile page.': 'Nie masz konta w ILIOS. Poproś o nie administratora. Jeśli masz konto z hasłem, zaloguj się hasłem i połącz je na stronie swojego profilu.',
  'This account is disabled. Ask an administrator.': 'To konto jest wyłączone. Zwróć się do administratora.',
  'Your ILIOS account, or the account at the login provider, is already linked.': 'Twoje konto w ILIOS albo konto u dostawcy logowania jest już połączone.',
  'You signed in at the login provider as somebody else than the person linked with this account.': 'U dostawcy logowania zalogowano się na inne konto niż to, które jest połączone z tym kontem.',
  'The login provider did not ask for your password again, so this does not confirm that it is you. Confirm with your ILIOS password or a passkey.': 'Dostawca logowania nie zapytał ponownie o hasło, więc to nie potwierdza, że to Ty. Potwierdź hasłem do ILIOS albo kluczem dostępu.',
  'Too many attempts. Wait a minute and try again.': 'Zbyt wiele prób. Odczekaj minutę i spróbuj ponownie.',
  'The sign-in through the login provider failed ({code}).': 'Logowanie przez dostawcę nie powiodło się ({code}).',

  // confirmation of sensitive changes
  'Confirm that it is you': 'Potwierdź, że to Ty',
  'One more step': 'Jeszcze jeden krok',
  'Confirmed': 'Potwierdzono',
  'Now repeat what you wanted to do.': 'Teraz powtórz to, co chcesz zrobić.',
  'The login provider did not help': 'Nie udało się u dostawcy logowania',
  'Your account is linked with the login provider': 'Konto jest połączone z dostawcą logowania',
  'The login provider confirmed your sign-in. ILIOS still needs your second step.': 'Dostawca logowania potwierdził logowanie. ILIOS potrzebuje jeszcze drugiego kroku.',
  'Your passkey was accepted, but it did not ask for a PIN, fingerprint or face. Type your password as well, then use the passkey once more.': 'Klucz dostępu jest dobry, ale nie zapytał o PIN, odcisk palca ani twarz. Wpisz także hasło, a potem użyj klucza jeszcze raz.',
  'Your account has no password in ILIOS. Sign in at the login provider again.': 'To konto nie ma hasła w ILIOS. Zaloguj się ponownie u dostawcy logowania.',
  'Each recovery code works only once. A passkey is the better choice here.': 'Każdy kod odzyskiwania działa tylko raz. Lepiej użyj tu klucza dostępu.',
  'Your account has no password in ILIOS, and this browser offers neither a passkey nor the login provider. Sign out and sign in again: that counts as a confirmation too.': 'To konto nie ma hasła w ILIOS, a ta przeglądarka nie daje do wyboru ani klucza dostępu, ani dostawcy logowania. Wyloguj się i zaloguj ponownie: to też jest potwierdzenie.',
  'Or, instead of typing:': 'Albo zamiast wpisywania:',
  '{provider} opens in this window and brings you back to this page. What you have not saved is lost, and you repeat the change afterwards.': '{provider} otworzy się w tym oknie, a potem wrócisz na tę stronę. Niezapisane zmiany przepadną, a tę czynność trzeba będzie powtórzyć.',
};
