// Passkeys in the browser (WebAuthn). The server sends the options as JSON and takes the answer as JSON; the browser
// converts both. Everything that can go wrong here ends as a `PasskeyError` with a sentence for people.

import { t } from '../i18n';

/** What `GET .../options` answers. */
export interface PasskeyOptions {
  publicKey: unknown;
}

export type PasskeyProblem = 'cancelled' | 'exists' | 'address' | 'certificate' | 'unsupported' | 'other';

export class PasskeyError extends Error {
  constructor(
    readonly problem: PasskeyProblem,
    message: string,
  ) {
    super(message);
    this.name = 'PasskeyError';
  }
}

/** Whether this browser can do it at all. Browsers hide the interface on pages without https, too. */
export function passkeysSupported(): boolean {
  return (
    typeof PublicKeyCredential === 'function' &&
    typeof PublicKeyCredential.parseCreationOptionsFromJSON === 'function' &&
    typeof PublicKeyCredential.parseRequestOptionsFromJSON === 'function' &&
    !!navigator.credentials
  );
}

/** The name the passkeys of this server belong to: it must be the name in the address bar. */
function expectedHost(options: PasskeyOptions): string | null {
  const k = options.publicKey as { rpId?: unknown; rp?: { id?: unknown } } | null | undefined;
  const host = k?.rpId ?? k?.rp?.id;
  return typeof host === 'string' && host ? host : null;
}

function explain(e: unknown, options: PasskeyOptions): PasskeyError {
  const name = e instanceof Error || e instanceof DOMException ? e.name : '';
  const said = e instanceof Error || e instanceof DOMException ? e.message : String(e);
  // Chrome and Edge after "continue anyway" on the certificate warning
  if (/certificate/i.test(said)) {
    return new PasskeyError('certificate', t('The browser refuses passkeys here because it does not trust the certificate of this server. Make this computer trust the server first, then open the console again.'));
  }
  switch (name) {
    case 'NotAllowedError':
    case 'AbortError':
      return new PasskeyError('cancelled', t('No passkey was used: the question was cancelled or took too long. If the browser asked nothing at all, it may not trust the certificate of this server.'));
    case 'InvalidStateError':
      return new PasskeyError('exists', t('This device already has a passkey for your account. You can use it to sign in.'));
    case 'SecurityError': {
      const host = expectedHost(options);
      const here = window.location.host;
      return new PasskeyError(
        'address',
        host
          ? t('Passkeys of this server work only at the address {host}, but this page was opened as {here}. Open ILIOS under that address, or ask an administrator to correct the web address in the settings.', { host, here })
          : t('Passkeys work only under the web address that is set for ILIOS, but this page was opened as {here}.', { here }),
      );
    }
    case 'NotSupportedError':
    case 'ConstraintError':
      return new PasskeyError('unsupported', t('This device cannot keep a passkey protected by a PIN, fingerprint or face check. Set up a screen lock, or use a phone or a security key.'));
    default:
      return new PasskeyError('other', t('The browser could not use a passkey: {why}', { why: said }));
  }
}

async function run(options: PasskeyOptions, ask: () => Promise<Credential | null>): Promise<unknown> {
  if (!passkeysSupported()) {
    throw new PasskeyError('unsupported', t('This browser cannot use passkeys. Update it, or use another one.'));
  }
  try {
    const credential = await ask();
    if (!credential) throw new DOMException('', 'NotAllowedError');
    return (credential as PublicKeyCredential).toJSON();
  } catch (e) {
    throw explain(e, options);
  }
}

/** Makes a new passkey on this device; the result goes to the server as it is. */
export function createPasskey(options: PasskeyOptions): Promise<unknown> {
  return run(options, () =>
    navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey as PublicKeyCredentialCreationOptionsJSON) }),
  );
}

/** Asks for an existing passkey; the result goes to the server as it is. */
export function askForPasskey(options: PasskeyOptions): Promise<unknown> {
  return run(options, () =>
    navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey as PublicKeyCredentialRequestOptionsJSON) }),
  );
}
