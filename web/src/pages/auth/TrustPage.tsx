// "Trust this server": reachable without signing in. The certificate and its fingerprint come over the very connection
// that is not trusted yet, so the page insists on comparing the fingerprint with what the server itself wrote down.

import { useState } from 'react';
import { Link } from 'react-router';
import { Download } from 'lucide-react';
import { useApiQuery } from '../../api/hooks';
import { useAuth } from '../../auth/AuthContext';
import { CodeBlock } from '../../components/JsonView';
import { QueryState } from '../../components/QueryState';
import { Button, CopyButton, Disclosure, Field, Input } from '../../components/ui';
import { saveTextFile } from '../../lib/saveFile';
import { AuthLayout } from './AuthLayout';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

export interface CaInfo {
  ca_pem: string;
  fingerprint_sha256: string;
  grpc_url: string;
}

const FILE = 'ilios-ca.crt';

const hex = (s: string) => s.replace(/[^0-9a-f]/gi, '').toLowerCase();

/** `ab12…` as `AB:12:…`, the way certificate viewers show it. */
export function groupFingerprint(s: string): string {
  return (hex(s).toUpperCase().match(/.{2}/g) ?? []).join(':');
}

/** Compares fingerprints however they are written: with colons, spaces, or a whole log line around them. */
export function sameFingerprint(pasted: string, actual: string): boolean {
  const want = hex(actual);
  if (want.length !== 64) return false;
  if (hex(pasted) === want) return true;
  return pasted.split(/[^0-9a-f:]+/i).some((part) => hex(part) === want);
}

function Compare({ fingerprint }: { fingerprint: string }) {
  const [text, setText] = useState('');
  const same = text.trim() !== '' && sameFingerprint(text, fingerprint);
  return (
    <>
      <Field label={t('Fingerprint from the server')} htmlFor="trust-fp" hint={t('Paste the value, or the whole line from the log.')}>
        <Input id="trust-fp" mono value={text} onChange={(e) => setText(e.target.value)} />
      </Field>
      <div aria-live="polite">
        {text.trim() === '' ? null : same ? (
          <p className="banner banner-good">{t('The fingerprints are the same. This certificate comes from your server, and you can install it.')}</p>
        ) : (
          <p className="banner banner-error">{t('The fingerprints are different. Do not install the certificate. Check that you copied the newest line, and if you did, somebody may be between you and the server.')}</p>
        )}
      </div>
    </>
  );
}

function Steps({ ca }: { ca: CaInfo }) {
  return (
    <div className="stack">
      <section className="stack-sm">
        <h2>{t('1. Download the certificate')}</h2>
        <div>
          <Button variant="primary" icon={<Download size={14} aria-hidden />} onClick={() => saveTextFile(FILE, ca.ca_pem, 'application/x-x509-ca-cert')}>
            {t('Download {file}', { file: FILE })}
          </Button>
        </div>
        <p>{t('Its SHA-256 fingerprint:')}</p>
        <div className="row" style={{ flexWrap: 'nowrap' }}>
          <span className="mono small break" data-testid="fingerprint">{groupFingerprint(ca.fingerprint_sha256)}</span>
          <CopyButton value={ca.fingerprint_sha256} label={t('Copy fingerprint')} />
        </div>
      </section>

      <section className="stack-sm">
        <h2>{t('2. Make sure it is really your server')}</h2>
        <p>{t('The server writes the same fingerprint to its log every time it starts. Look it up on the server itself, not through this page.')}</p>
        <p>{t('On a Linux server:')}</p>
        <CodeBlock copy>{'sudo journalctl -u ilios-server | grep "agent CA"'}</CodeBlock>
        <p>{t('On a Windows server, in PowerShell started as administrator:')}</p>
        <CodeBlock copy>{'Select-String "agent CA" "$env:ProgramData\\ILIOS\\server\\logs\\ilios-server.log" | Select-Object -Last 1'}</CodeBlock>
        <Compare fingerprint={ca.fingerprint_sha256} />
      </section>

      <section className="stack-sm">
        <h2>{t('3. Install it on this computer')}</h2>
        <Disclosure title={t('Windows (Edge and Chrome)')} defaultOpen>
          <p>{t('In PowerShell started as administrator, in the folder with the downloaded file:')}</p>
          <CodeBlock copy>{`Import-Certificate -FilePath .\\${FILE} -CertStoreLocation Cert:\\LocalMachine\\Root`}</CodeBlock>
          <p>
            {t('Without PowerShell: open the file, choose Install Certificate, Local Machine, then “Place all certificates in the following store”, and select Trusted Root Certification Authorities. For many computers use Group Policy: Computer Configuration, Policies, Windows Settings, Security Settings, Public Key Policies.')}
          </p>
        </Disclosure>
        <Disclosure title="Linux">
          <p>{t('Debian and Ubuntu:')}</p>
          <CodeBlock copy>{`sudo cp ${FILE} /usr/local/share/ca-certificates/ && sudo update-ca-certificates`}</CodeBlock>
          <p>{t('Fedora, Red Hat and similar:')}</p>
          <CodeBlock copy>{`sudo cp ${FILE} /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust`}</CodeBlock>
          <p>{t('Browsers on Linux often keep a list of their own. If the warning stays, import the file in the browser’s certificate settings, under Authorities.')}</p>
        </Disclosure>
        <Disclosure title="macOS">
          <CodeBlock copy>{`sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ${FILE}`}</CodeBlock>
        </Disclosure>
        <Disclosure title={t('Firefox on any system')}>
          <p>
            {t('Open Settings, Privacy & Security, Certificates, View Certificates. On the Authorities tab choose Import, select the file, and tick “Trust this CA to identify websites”.')}
          </p>
        </Disclosure>
        <p>{t('Then close the browser completely and open the console again.')}</p>
      </section>

      <Disclosure title={t('Use your own certificate instead')}>
        <p>
          <T text="If your organisation has a certificate for this server that browsers already trust, nobody has to install anything. Set these lines in the <span>[http]</span> section of server.toml, with your own paths, and restart the server:" tags={{ span: (c) => <span className="mono">{c}</span> }} />
        </p>
        <CodeBlock copy>{'tls = "files"\ncert_file = "/etc/ilios/tls/server.crt"\nkey_file = "/etc/ilios/tls/server.key"'}</CodeBlock>
        <p>{t('Both files are in PEM format. The connection of the monitored computers does not change: they keep using the certificate above.')}</p>
      </Disclosure>
    </div>
  );
}

export default function TrustPage() {
  const { me } = useAuth();
  const q = useApiQuery<CaInfo>('/pki/ca', undefined, { staleTime: 600_000 });
  return (
    <AuthLayout
      wide
      title={t('Trust this server')}
      subtitle={t('Browsers warn about this console because the server made its own certificate. The connection is encrypted, but the browser cannot tell whether it is your server. Once you install the server’s certificate, it can.')}
    >
      <QueryState query={q}>{(ca) => <Steps ca={ca} />}</QueryState>
      <p>
        <Link to={me ? '/' : '/login'}>{me ? t('Back to the console') : t('Back to sign in')}</Link>
      </p>
    </AuthLayout>
  );
}
