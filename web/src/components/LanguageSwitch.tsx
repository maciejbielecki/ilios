import { Languages } from 'lucide-react';
import { chooseLanguage, language, LANGUAGES } from '../i18n';

/** The choice of the language on the pages before sign-in. Each language is written in itself, so that anyone finds theirs. */
export function LanguageSwitch() {
  return (
    <div className="lang-switch" role="group" aria-label="Language / Język">
      <Languages size={14} aria-hidden />
      {LANGUAGES.map((l) => (
        <button key={l.id} type="button" lang={l.id} aria-pressed={l.id === language()} onClick={() => chooseLanguage(l.id)}>
          {l.name}
        </button>
      ))}
    </div>
  );
}
