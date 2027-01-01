import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { applyAppearance, readAppearance } from './lib/theme';
import { startI18n } from './lib/i18n';
// The catalogues register themselves. A language that is not imported simply does not exist.
import './lib/i18n/pt-BR';
import './lib/i18n/es';
import './lib/i18n/zh';
import './lib/i18n/ja';
import './lib/i18n/ru';
import './lib/i18n/ar';
import './styles.css';

// Before the first paint, so the console opens in the chosen palette instead
// of flashing the default one on the way there.
applyAppearance(readAppearance());
startI18n();

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
