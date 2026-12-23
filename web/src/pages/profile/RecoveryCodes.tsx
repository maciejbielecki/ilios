import { Button, CopyButton } from '../../components/ui';
import { t } from '../../i18n';
import { T } from '../../i18n/T';

/** The recovery codes, the only time they are shown. */
export function RecoveryCodes({ codes, onSaved }: { codes: string[]; onSaved: () => void }) {
  return (
    <div className="stack-sm">
      <div className="banner banner-warn" role="alert">
        <T text="<b>Save these recovery codes now.</b> If you lose your phone or your passkey, one of them lets you in. Each works once, and they will not be shown again. Earlier codes no longer work." tags={{ b: (c) => <strong>{c}</strong> }} />
      </div>
      <div className="row-between">
        <span className="section-title">{t('Recovery codes')}</span>
        <CopyButton value={codes.join('\n')} label={t('Copy all recovery codes')} />
      </div>
      <div className="secret-box" style={{ display: 'grid', gridTemplateColumns: 'repeat(2, minmax(0,1fr))', gap: 4 }}>
        {codes.map((c) => (
          <span key={c}>{c}</span>
        ))}
      </div>
      <div className="form-actions">
        <Button variant="primary" onClick={onSaved}>
          {t('I have saved them')}
        </Button>
      </div>
    </div>
  );
}
