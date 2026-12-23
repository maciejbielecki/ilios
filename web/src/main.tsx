import '@fontsource/ibm-plex-sans/400.css';
import '@fontsource/ibm-plex-sans/500.css';
import '@fontsource/ibm-plex-sans/600.css';
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/500.css';
import './styles/app.css';
import './styles/diagram.css';
import { startLanguage } from './i18n';
import { initTheme } from './lib/theme';

initTheme();

// The language first, then everything that shows text: nothing appears in the wrong language, and
// tables at the top of a module may call `t()`. Keep modules with texts out of this file.
void startLanguage().then(() => import('./start'));
