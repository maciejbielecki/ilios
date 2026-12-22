// "Install the agent" on the Add computer page: one main path per operating system, the others folded away.
// Only methods the repository provides (docs/install/INSTALL.md §8 and §9).

import { Check, Copy, Download } from 'lucide-react';
import { useState, type ReactNode } from 'react';
import { CodeBlock } from '../../components/JsonView';
import { Button, Disclosure } from '../../components/ui';
import { saveTextFile } from '../../lib/saveFile';
import type { ReleaseFiles } from '../../lib/release';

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
          {state === 'done' ? 'Code copied' : 'Copy code'}
        </Button>
        <Button icon={<Download size={14} aria-hidden />} onClick={() => saveTextFile('bundle.txt', `${code}\n`)}>
          Save code as bundle.txt
        </Button>
      </div>
      {state === 'failed' ? <p className="small enroll-note" role="alert">The browser did not allow copying. Select the code below and press Ctrl+C.</p> : null}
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
      The file comes from the same release as this server, version {files.version}. If the link does not open, take the file from where you got the server.
    </p>
  );
}

function Windows({ code, files, commands, many }: { code: string; files: ReleaseFiles; commands: string; many: boolean }) {
  const wizard = (
    <ol className="enroll-how">
      <li>
        On the computer, download <FileLink files={files} name={files.msi} /> and open it. Windows warns that the publisher is unknown, because the file is not signed; choose to run it.
      </li>
      <li>
        Copy this code. Setup calls it the enrollment bundle.
        <CopyCode code={code} />
      </li>
      <li>Paste it into Setup on the page “Connect this computer to ILIOS”, then finish Setup.</li>
    </ol>
  );
  const unattended = (
    <div className="stack-sm">
      <p className="small enroll-note">
        For a deployment tool (Group Policy, Intune, PDQ) or a remote session. Put <FileLink files={files} name={files.msi} /> and the code, saved as{' '}
        <span className="mono">bundle.txt</span>, where every computer can read them, and run this as administrator:
      </p>
      <CodeBlock copy>{`msiexec /i ${files.msi} /qn ENROLL_BUNDLE_FILE=C:\\path\\bundle.txt`}</CodeBlock>
      <p className="small enroll-note">Repeating the command is safe: a computer that is connected already stays as it is. Delete bundle.txt when all computers are connected.</p>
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
        <Disclosure title="By hand, with the setup wizard" id="enr-wizard">
          <p className="small enroll-note">On each computer open <FileLink files={files} name={files.msi} /> and paste the code on the page “Connect this computer to ILIOS”.</p>
        </Disclosure>
      ) : (
        <Disclosure title="Without the wizard, for many computers" id="enr-silent">
          {unattended}
        </Disclosure>
      )}
      <Disclosure title="With a PowerShell script" id="enr-script">
        <div className="stack-sm">
          <p className="small enroll-note">
            Unzip <FileLink files={files} name={files.windowsZip} />, open PowerShell 7 as administrator in the folder <span className="mono">{files.windowsDir}</span>, put{' '}
            <span className="mono">bundle.txt</span> there and run:
          </p>
          <CodeBlock copy>{'pwsh .\\install\\install-agent.ps1 -BundleFile .\\bundle.txt'}</CodeBlock>
        </div>
      </Disclosure>
      {commands ? (
        <Disclosure title="The agent is installed already, only connect it" id="enr-connect">
          <div className="stack-sm">
            <p className="small enroll-note">Run in PowerShell as administrator on the computer:</p>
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
          Copy the file for the computer to it: <FileLink files={files} name={files.deb} /> for Debian and Ubuntu, <FileLink files={files} name={files.rpm} /> for Fedora, Red Hat and
          similar systems.
        </li>
        <li>
          Install it, in the folder where the file is. On Debian and Ubuntu:
          <CodeBlock copy>{`sudo apt install ./${files.deb}`}</CodeBlock>
          On Fedora, Red Hat and similar systems:
          <CodeBlock copy>{`sudo dnf install ./${files.rpm}`}</CodeBlock>
        </li>
        <li>
          Connect the computer to this server:
          <CodeBlock copy>{commands}</CodeBlock>
        </li>
      </ol>
      <Origin files={files} />
      <Disclosure title="With the install script, for other distributions with systemd" id="enr-script">
        <div className="stack-sm">
          <p className="small enroll-note">
            Download <FileLink files={files} name={files.linuxTar} />, save the code as <span className="mono">bundle.txt</span> in the same folder and run:
          </p>
          <CodeBlock copy>{`tar xzf ${files.linuxTar}\nsudo ./${files.linuxDir}/install/install-agent.sh --bundle-file bundle.txt`}</CodeBlock>
        </div>
      </Disclosure>
      <Disclosure title="Only the code" id="enr-code">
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
