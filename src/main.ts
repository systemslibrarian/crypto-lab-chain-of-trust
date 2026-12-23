import './style.css';
import { generateLabPki } from './pki/certgen';
import { mountChainOfTrustChallenge } from './student-challenge';
import { renderByo } from './ui/byo';
import { renderInspector } from './ui/inspector';
import { renderMechanism } from './ui/mechanism';
import { renderPuzzle } from './ui/puzzle';
import { renderTrust } from './ui/trust';

// The dated notice is presentation only; dismissal lasts for this page view.
const curveStatus = document.getElementById('curve-status-2026-12');
document.getElementById('dismiss-curve-status')?.addEventListener('click', () => {
  if (curveStatus) curveStatus.hidden = true;
  document.getElementById('intro-h')?.focus();
});

async function boot(): Promise<void> {
  const loading = document.getElementById('loading')!;
  try {
    const pki = await generateLabPki();
    loading.textContent = 'Lab PKI ready — 19 certificates, fresh ECDSA P-256 keys for this session only.';

    const section = (id: string): HTMLElement => {
      const s = document.getElementById(id)!;
      s.hidden = false;
      return s;
    };

    renderMechanism(section('mechanism'), pki);
    // Inspector renders before the puzzle so failed checks can deep-link to
    // their evidence; DOM order is fixed by the static section shells.
    const inspector = renderInspector(section('inspector'), pki);
    renderPuzzle(section('puzzle'), pki, inspector.show);
    renderTrust(section('truststore'), pki);
    renderByo(section('byo'), pki);

    // A link to an exhibit from the strip (#mechanism ... #byo) that opened the page found
    // the exhibit still hidden, so the browser could not go there. Go there now.
    const target = location.hash.slice(1);
    if (['mechanism', 'puzzle', 'truststore', 'inspector', 'byo'].includes(target)) {
      document.getElementById(target)?.scrollIntoView({ block: 'start' });
    }
  } catch (err) {
    loading.textContent = `Failed to generate the lab PKI: ${err instanceof Error ? err.message : String(err)}`;
  }
}

function mountChallenge(): void {
  const challenge = document.getElementById('challenge');
  if (!challenge) return;
  mountChainOfTrustChallenge(challenge);

  // Earlier Challenge links in the Crypto Lab catalog used these two names.
  const openOldLinks = (): void => {
    if (location.hash !== '#student-adversary' && location.hash !== '#attack-challenge') return;
    history.replaceState(null, '', `${location.pathname}${location.search}#challenge`);
    challenge.scrollIntoView({ block: 'start' });
  };
  openOldLinks();
  window.addEventListener('hashchange', openOldLinks);

  // The browser followed a link to the Challenge before the exhibits above it were drawn.
  // They have pushed the Challenge down, so go there again.
  if (/^#(challenge$|share=)/.test(location.hash)) challenge.scrollIntoView({ block: 'start' });
}

// The exhibits are drawn when the certificates are ready. The Challenge comes after them,
// also when that failed: it makes its own certificates.
void boot().finally(mountChallenge);
