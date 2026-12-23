// "Install the agent" on the Add computer page: one main path per operating system, the others folded away.
// Only methods the repository provides (docs/install/INSTALL.md §8 and §9).

import { Check, Copy, Download } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { CodeBlock } from '../../components/JsonView';
import { Button, Disclosure } from '../../components/ui';
import { saveTextFile } from '../../lib/saveFile';
import type { ReleaseFiles } from '../../lib/release';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

export type InstallOs = 'windows' | 'linux';

/** The command lines of the server's `install.*` text without its explanatory `#` comments. */
export function commandLines(text: string): string {
  return text
    .split('\n')
    .filter((l) => l.trim() !== '' && !l.trim().startsWith('#'))
    .join('\n');
}

function CopyCode({ code }: { code: string }) {
  const [state, setState] = useState<'idle' | 'done' | 'failed'>('idle');
  return (
    <div className="stack-sm">
      <div className="row">
        <Button
          variant="primary"
          icon={state === 'done' ? <Check size={14} aria-hidden /> : <Copy size={14} aria-hidden />}
          onClick={() => {
            const w = navigator.clipboard?.writeText(code);
            if (!w) return setState('failed');
            w.then(() => setState('done'), () => setState('failed'));
          }}
        >
          {state === 'done' ? t('Code copied') : t('Copy code')}
        </Button>
        <Button icon={<Download size={14} aria-hidden />} onClick={() => saveTextFile('bundle.txt', `${code}\n`)}>
          {t('Save code as bundle.txt')}
        </Button>
      </div>
      {state === 'failed' ? <p className="small enroll-note" role="alert">{t('The browser did not allow copying. Select the code below and press Ctrl+C.')}</p> : null}
      <div className="secret-box" data-testid="install-code">{code}</div>
    </div>
  );
}

function FileLink({ files, name, children }: { files: ReleaseFiles; name: string; children?: ReactNode }) {
  const url = files.url(name);
  return url ? (
    <a href={url} target="_blank" rel="noreferrer noopener" className="mono break">
      {children ?? name}
    </a>
  ) : (
    <span className="mono break">{name}</span>
  );
}

function Origin({ files }: { files: ReleaseFiles }) {
  return (
    <p className="small enroll-note">
      {t('The file comes from the same release as this server, version {version}. If the link does not open, take the file from where you got the server.', { version: files.version })}
    </p>
  );
}

function Windows({ code, files, commands, many }: { code: string; files: ReleaseFiles; commands: string; many: boolean }) {
  const wizard = (
    <ol className="enroll-how">
      <li>
        <T text="On the computer, download {fileLink} and open it. Windows warns that the publisher is unknown, because the file is not signed; choose to run it." values={{ fileLink: <FileLink files={files} name={files.msi} /> }} />
      </li>
      <li>
        {t('Copy this code. Setup calls it the enrollment bundle.')}
        <CopyCode code={code} />
      </li>
      <li>{t('Paste it into Setup on the page “Connect this computer to ILIOS”, then finish Setup.')}</li>
    </ol>
  );
  const unattended = (
    <div className="stack-sm">
      <p className="small enroll-note">
        <T text="For a deployment tool (Group Policy, Intune, PDQ) or a remote session. Put {fileLink} and the code, saved as <span>bundle.txt</span>, where every computer can read them, and run this as administrator:" values={{ fileLink: <FileLink files={files} name={files.msi} /> }} tags={{ span: (c) => <span className="mono">{c}</span> }} />
      </p>
      <CodeBlock copy>{`msiexec /i ${files.msi} /qn ENROLL_BUNDLE_FILE=C:\\path\\bundle.txt`}</CodeBlock>
      <p className="small enroll-note">{t('Repeating the command is safe: a computer that is connected already stays as it is. Delete bundle.txt when all computers are connected.')}</p>
    </div>
  );
  return (
    <div className="stack">
      {many ? (
        <>
          <CopyCode code={code} />
          {unattended}
        </>
      ) : (
        wizard
      )}
      <Origin files={files} />
      {many ? (
        <Disclosure title={t('By hand, with the setup wizard')} id="enr-wizard">
          <p className="small enroll-note"><T text="On each computer open {fileLink} and paste the code on the page “Connect this computer to ILIOS”." values={{ fileLink: <FileLink files={files} name={files.msi} /> }} /></p>
        </Disclosure>
      ) : (
        <Disclosure title={t('Without the wizard, for many computers')} id="enr-silent">
          {unattended}
        </Disclosure>
      )}
      <Disclosure title={t('With a PowerShell script')} id="enr-script">
        <div className="stack-sm">
          <p className="small enroll-note">
            <T text="Unzip {fileLink}, open PowerShell 7 as administrator in the folder {folder}, put <span>bundle.txt</span> there and run:" values={{ fileLink: <FileLink files={files} name={files.windowsZip} />, folder: <span className="mono">{files.windowsDir}</span> }} tags={{ span: (c) => <span className="mono">{c}</span> }} />
          </p>
          <CodeBlock copy>{'pwsh .\\install\\install-agent.ps1 -BundleFile .\\bundle.txt'}</CodeBlock>
        </div>
      </Disclosure>
      {commands ? (
        <Disclosure title={t('The agent is installed already, only connect it')} id="enr-connect">
          <div className="stack-sm">
            <p className="small enroll-note">{t('Run in PowerShell as administrator on the computer:')}</p>
            <CodeBlock copy>{commands}</CodeBlock>
          </div>
        </Disclosure>
      ) : null}
    </div>
  );
}

function Linux({ code, files, commands }: { code: string; files: ReleaseFiles; commands: string }) {
  return (
    <div className="stack">
      <ol className="enroll-how">
        <li>
          <T text="Copy the file for the computer to it: {deb} for Debian and Ubuntu, {rpm} for Fedora, Red Hat and similar systems." values={{ deb: <FileLink files={files} name={files.deb} />, rpm: <FileLink files={files} name={files.rpm} /> }} />
        </li>
        <li>
          {t('Install it, in the folder where the file is. On Debian and Ubuntu:')}
          <CodeBlock copy>{`sudo apt install ./${files.deb}`}</CodeBlock>
          {t('On Fedora, Red Hat and similar systems:')}
          <CodeBlock copy>{`sudo dnf install ./${files.rpm}`}</CodeBlock>
        </li>
        <li>
          {t('Connect the computer to this server:')}
          <CodeBlock copy>{commands}</CodeBlock>
        </li>
      </ol>
      <Origin files={files} />
      <Disclosure title={t('With the install script, for other distributions with systemd')} id="enr-script">
        <div className="stack-sm">
          <p className="small enroll-note">
            <T text="Download {fileLink}, save the code as <span>bundle.txt</span> in the same folder and run:" values={{ fileLink: <FileLink files={files} name={files.linuxTar} /> }} tags={{ span: (c) => <span className="mono">{c}</span> }} />
          </p>
          <CodeBlock copy>{`tar xzf ${files.linuxTar}\nsudo ./${files.linuxDir}/install/install-agent.sh --bundle-file bundle.txt`}</CodeBlock>
        </div>
      </Disclosure>
      <Disclosure title={t('Only the code')} id="enr-code">
        <CopyCode code={code} />
      </Disclosure>
    </div>
  );
}

export function InstallSteps({ os, code, commands, files, many }: { os: InstallOs; code: string; commands: { windows?: string; linux?: string }; files: ReleaseFiles; many: boolean }) {
  return os === 'windows' ? (
    <Windows code={code} files={files} commands={commandLines(commands.windows ?? '')} many={many} />
  ) : (
    <Linux code={code} files={files} commands={commandLines(commands.linux ?? '')} />
  );
}
