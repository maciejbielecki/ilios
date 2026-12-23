import { Link } from 'react-router';
import { CodeBlock } from '../../components/JsonView';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

/** The user name as typed, only when it is safe to put into a command line. */
function commandName(username: string): string {
  const u = username.trim();
  return /^[A-Za-z0-9][A-Za-z0-9._@-]*$/.test(u) ? u : 'NAME';
}

function Commands({ action, name }: { action: 'reset-password' | 'reset-mfa'; name: string }) {
  return (
    <>
      <p>{t('On a Linux server:')}</p>
      <CodeBlock copy>{`sudo ilios-server -c /etc/ilios/server.toml admin ${action} --username ${name}`}</CodeBlock>
      <p>{t('On a Windows server, in PowerShell started as administrator:')}</p>
      <CodeBlock copy>{`& "$env:ProgramFiles\\ILIOS\\ilios-server.exe" -c "$env:ProgramData\\ILIOS\\server\\server.toml" admin ${action} --username ${name}`}</CodeBlock>
    </>
  );
}

/** "Can't sign in?": what to do without anybody's help, from the easiest way to the last resort. */
export function SignInHelp({ username, mfa }: { username: string; mfa: boolean }) {
  const name = commandName(username);
  return (
    <details className="auth-help">
      <summary>{t('Can’t sign in?')}</summary>
      {mfa ? (
        <>
          <p>
            <T text="<b>You lost your phone.</b> Type one of the recovery codes you saved when you set up the second step. Another administrator can also turn it off for you, under Settings, Users." tags={{ b: (c) => <strong>{c}</strong> }} />
          </p>
          <p>{t('If neither is possible, someone with access to the ILIOS server can turn the second step off for your account.')}</p>
          <Commands action="reset-mfa" name={name} />
        </>
      ) : (
        <>
          <p>
            <T text="<b>You forgot the password.</b> Another administrator can set a new one for you, under Settings, Users." tags={{ b: (c) => <strong>{c}</strong> }} />
          </p>
          <p>{t('If there is no other administrator, someone with access to the ILIOS server can set a new password. The command asks for it, and it unlocks a locked account.')}</p>
          <Commands action="reset-password" name={name} />
          <p>
            <T text="<b>The password is right but not accepted.</b> After several wrong attempts the account is locked for a while. Wait 15 minutes and try again." tags={{ b: (c) => <strong>{c}</strong> }} />
          </p>
        </>
      )}
      <p>
        <strong>{t('The browser warns about this page.')}</strong> <Link to="/trust">{t('See how to make this computer trust the server.')}</Link>
      </p>
    </details>
  );
}
