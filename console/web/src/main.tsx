import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App } from './App';
import { applyAppearance, readAppearance } from './lib/theme';
import './styles.css';

// Before the first paint, so the console opens in the chosen palette instead
// of flashing the default one on the way there.
applyAppearance(readAppearance());

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
