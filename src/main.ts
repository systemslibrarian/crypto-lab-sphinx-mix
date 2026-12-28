/**
 * Sphinx Mix — page shell.
 *
 * Builds the hero, the plain-language on-ramp, the honest-scoping notice, the
 * seven acts, the Challenge, the negative claim and the failure-code reference. The acts render
 * LAZILY on first activation; a tab that has never been clicked holds an empty
 * container, which is deliberate — it keeps first paint cheap and it is what
 * the accessibility gate drives through.
 */
import './style.css';
import { el, clear, disclosure, pill } from './ui/dom';
import { renderBuild } from './ui/act-build';
import { renderPeel } from './ui/act-peel';
import { renderLength } from './ui/act-length';
import { renderReplay } from './ui/act-replay';
import { renderTagging } from './ui/act-tagging';
import { renderTiming } from './ui/act-timing';
import { renderLeak } from './ui/act-leak';
import { FAILURE_CODES, FAILURE_TEXT } from './sphinx/errors';
import { mountSphinxMixChallenge } from './student-challenge';
import { HEADER_LEN, KAPPA, MAX_HOPS, PACKET_LEN, PAYLOAD_LEN } from './sphinx/params';

interface Act {
  id: string;
  num: string;
  label: string;
  render: (root: HTMLElement) => void;
}

// [extension] point -- a further act (an active n-1 flooding attack, or a
// Loopix-style multi-round intersection attack) is one entry here plus one
// module in src/ui/. The tab machinery and the lazy render key off this
// array; the a11y drive in e2e/gate.ts names each act and must be extended
// by hand, which is deliberate -- an act nobody drove is an act nobody scanned.
const ACTS: Act[] = [
  { id: 'build', num: '01', label: 'Build a path', render: renderBuild },
  { id: 'peel', num: '02', label: 'Peel', render: renderPeel },
  { id: 'length', num: '03', label: 'Fixed length', render: renderLength },
  { id: 'replay', num: '04', label: 'Replay', render: renderReplay },
  { id: 'tagging', num: '05', label: 'Tagging', render: renderTagging },
  { id: 'timing', num: '06', label: 'Timing correlation', render: renderTiming },
  { id: 'leak', num: '07', label: 'Path length leak', render: renderLeak },
  // Not lazy: `mount` fills this panel, because its callout stands under the hero on arrival.
  { id: 'challenge', num: '08', label: 'Challenge', render: () => {} },
];

function hero(): HTMLElement {
  return el('header', { class: 'cl-hero' }, [
    el('div', { class: 'cl-hero-main' }, [
      el('h1', { class: 'cl-hero-title', text: 'Sphinx Mix' }),
      el('p', { class: 'cl-hero-sub', text: 'Mix-network packet format · Danezis & Goldberg, IEEE S&P 2009' }),
      el('p', {
        class: 'cl-hero-desc',
        text:
          'Peel a real Sphinx packet across three mixes — per-hop ristretto255 blinding, a header that never changes length, a LIONESS-protected payload — then see how a one-sender network gives zero sender uncertainty while every performed packet check passes.',
      }),
    ]),
    el('aside', { class: 'cl-hero-why', 'aria-label': 'Why it matters' }, [
      el('span', { class: 'cl-hero-why-label', text: 'WHY IT MATTERS' }),
      el('p', {
        class: 'cl-hero-why-text',
        text:
          'A packet can pass every cryptographic check while its timing still gives an observer clues. Nym and Katzenpost use Sphinx-based formats, and the Loopix design uses a variant. This lesson uses its own teaching profile.',
      }),
    ]),
  ]);
}

function intro(): HTMLElement {
  const wrap = el('section', { class: 'intro', 'aria-label': 'What this is' });
  wrap.append(
    el('div', { class: 'card' }, [
      el('h2', { text: 'What is a mix network?' }),
      el('p', {}, [
        'An observer on a network link can see packet timing and the source and destination in exposed network headers even when the message is encrypted. On the sender-to-first-mix link, the visible destination is the first relay. ',
        el('a', {
          href: 'https://www.rfc-editor.org/rfc/rfc6973.html#section-5.1.1',
          text: 'IETF privacy considerations for traffic analysis',
        }),
      ]),
      el('p', {
        text:
          'A mix network uses relays, called mixes, to make it harder to link the sender’s traffic to the eventual delivery. On a multi-hop route, each relay peels off one layer of encryption and reads its own routing instruction. The exit recognises the delivery instruction. A fixed-size header and a different secret at each hop protect the route. The header MAC covers the routing block. On delivery, the recipient checks for the 16-byte zero prefix and valid payload format. Passing those checks establishes format only.',
      }),
      el('p', {
        text:
          'A packet can change at every hop while traffic patterns still reveal who is talking to whom. Peel measures changes in the routing bytes. Those measurements describe diffusion and format. Individual bytes can still match after a wide-block change. A computational unlinkability guarantee instead limits an observer’s ability to link packets under a specified adversary model.',
      }),
    ])
  );
  return wrap;
}

function scopeNotice(): HTMLElement {
  return el('div', { class: 'callout callout-scope' }, [
    el('span', { class: 'callout-label', text: 'NOT PRODUCTION CRYPTO — A TEACHING DEMO' }),
    el('p', {
      text:
        'What is real: the ristretto255 group operations, the per-hop blinding chain, the HMAC-SHA256 header MACs, the ChaCha20 filler and routing-block keystream, the LIONESS wide-block permutation, every failure check, and every packet built or peeled anywhere on this page. All of it runs in your browser; no key material leaves the tab, and there is no backend to send it to.',
    }),
    el('p', { id: 'packet-validation-scope' }, [
      'The test suite checks individual primitives against published reference values. Complete classroom packets are checked by building them, peeling each hop and comparing the recovered message. ',
      el('a', {
        href: 'https://github.com/lightning/bolts/blob/master/04-onion-routing.md#test-vector',
        text: 'Lightning BOLT #4',
      }),
      ' publishes test vectors for its own packet format.',
    ]),
    el('p', {
      text:
        'What is simulated: the traffic, relay scheduling, and observer. Act 6 queues all packets before the first round. The mixes process the queues and release pools in integer rounds. The packets are constructed and processed with the teaching format. The timing and sender uncertainty come from the configured model.',
    }),
    el('p', {
      text:
        'What this is not: a deployable mix. Nothing here is constant-time — JavaScript offers no timing guarantees at all — there is no directory authority, no key rotation, no epoch handling, no packet-size negotiation, and the mix keys are regenerated on every page load.',
    }),
  ]);
}

function negativeClaim(): HTMLElement {
  return el('section', { class: 'callout callout-neg', 'aria-label': 'What this does not prove' }, [
    el('span', { class: 'callout-label', text: 'WHAT SPHINX DOES NOT PROVE' }),
    el('p', {
      text:
        'Sphinx aims to hide the correspondence between incoming and outgoing packets. A security proof applies to the specific construction and adversary model it analyses. A 2024 analysis proves a modified Sphinx construction under Gap Diffie–Hellman. The browser’s forward-only profile illustrates the packet mechanics. Anonymity also depends on how the network mixes real traffic.',
    }),
    el('p', {
      text:
        'Act 7 illustrates two published limits of the original design. With zero padding the exit learns the path length by counting the zeros, and delivery can still fail when a payload is corrupted (Kuhn, Beck and Strufe, arXiv:1910.13772).',
    }),
    el('a', { href: 'https://doi.org/10.56553/popets-2024-0140', text: 'Read the 2024 Sphinx security analysis' }),
    el('p', {
      text:
        'The evidence is act 6’s first preset: one sender, immediate forwarding. All performed packet checks pass. Each modeled sender distribution has entropy 0 bits because there is only one possible sender. The entropy here measures sender uncertainty. Several packets can share that sender.',
    }),
  ]);
}

function failureReference(): HTMLElement {
  const list = el('div', { role: 'list' });
  for (const code of FAILURE_CODES) {
    list.append(
      el('div', { role: 'listitem', class: 'card card-tight' }, [
        el('p', {}, [pill('bad', code)]),
        el('p', { class: 'status-line', text: FAILURE_TEXT[code] }),
      ])
    );
  }
  return disclosure(`The ${FAILURE_CODES.length} ways a packet dies here`, [
    el('p', {
      text: 'Each of these is a real code returned by the mix layer, not a message the page writes. Every one is reachable from a control on this page, and every one is covered by a test.',
    }),
    list,
  ]);
}

function learnerCheck(): HTMLElement {
  const result = el('p', { class: 'status-line', role: 'status', 'aria-live': 'polite' });
  const opts = el('div', { class: 'check-opts' });
  const answers: [string, boolean, string][] = [
    [
      'The relay authenticated the whole packet.',
      false,
      'This relay checks γ over the routing block. The payload is outside that check.',
    ],
    [
      'The routing block passed. Payload format is checked separately.',
      true,
      'The MAC checks the routing block under this hop’s secret. At delivery the lab checks the payload’s length, zero prefix and declared message length. Passing those format checks gives no evidence of who sent the message.',
    ],
    [
      'The recipient has accepted the payload format.',
      false,
      'The relay’s result precedes the delivery checks. Open Peel to see the routing result and the separate payload result.',
    ],
  ];
  for (const [label, ok, why] of answers) {
    const b = el('button', { type: 'button', class: 'check-opt', text: label });
    b.addEventListener('click', () => {
      clear(result);
      result.append(ok ? pill('ok', 'Correct') : pill('bad', 'Not quite'), ' ', why);
    });
    opts.append(b);
  }
  return disclosure('Check yourself: what does a valid routing-block MAC establish?', [
    opts,
    result,
  ]);
}

function parameters(): HTMLElement {
  return disclosure('The parameters this lab runs at', [
    el('p', {
      text: `κ = ${KAPPA} bytes (the security parameter: MAC length, routing-id length, filler quantum). r = ${MAX_HOPS} (maximum path length). Routing block β = (2r + 1)·κ bytes. Header = ${HEADER_LEN} bytes. Payload = ${PAYLOAD_LEN} bytes. Whole packet = ${PACKET_LEN} bytes, for every path length.`,
    }),
    el('p', {
      text:
        'The sender predicts the routing secrets by multiplying blinding scalars modulo the group order. Successive X25519 calls still compose as group operations using their decoded scalars. RFC 7748 §5 clamps each 32-byte scalar input, so a single X25519 call clamps the encoded product again and generally uses a different scalar. This lab uses ristretto255 (RFC 9496) for ordinary scalar multiplication in a prime-order group with canonical encodings.',
    }),
    el('p', {
      text:
        'This teaching profile derives 32-byte keys for ChaCha20, HMAC and LIONESS and truncates the header MAC to κ. RFC 8439 ChaCha20 uses a 32-byte key. The original ChaCha design also specified 16-byte keys. The final routing block uses a fixed κ-byte END marker because the lab has one recipient.',
    }),
  ]);
}

/**
 * The exhibit strip (the shared lab layout): one tab per act, numbered 01 to
 * 08 in an aria-hidden span so each tab is named by its title alone. `endOfMain`
 * is the content that belongs to the acts -- the scope notice, the negative
 * claim, the learner check, the failure codes and the parameters -- and closes
 * <main>, before Further reading.
 */
function tabs(endOfMain: HTMLElement[]): HTMLElement {
  const nav = el('nav', { 'aria-label': 'Acts' });
  const tablist = el('div', { class: 'exhibit-strip', role: 'tablist', 'aria-label': 'Acts' });
  const main = el('main');
  const rendered = new Set<string>();

  const panels = ACTS.map((act) => {
    const panel = el('div', {
      class: 'tab-panel',
      id: `panel-${act.id}`,
      role: 'tabpanel',
      'aria-labelledby': `tab-${act.id}`,
      tabindex: '0',
      hidden: true,
    });
    main.append(panel);
    return panel;
  });

  const buttons = ACTS.map((act, i) => {
    const b = el('button', {
      type: 'button',
      class: 'tab-btn exhibit-strip-item',
      id: `tab-${act.id}`,
      role: 'tab',
      'aria-controls': `panel-${act.id}`,
      'aria-selected': i === 0 ? 'true' : 'false',
      tabindex: i === 0 ? '0' : '-1',
    });
    b.append(el('span', { class: 'exhibit-strip-num', 'aria-hidden': 'true', text: act.num }), act.label);
    b.addEventListener('click', (event) => {
      select(i);
      // Pointer activation jumps to the act. Keyboard activation keeps the
      // focused tab visible so the reader can move into the panel with Tab.
      if (event.detail > 0) panels[i]!.scrollIntoView({ block: 'start' });
    });
    b.addEventListener('keydown', (e) => {
      const k = (e as KeyboardEvent).key;
      if (k !== 'ArrowLeft' && k !== 'ArrowRight' && k !== 'Home' && k !== 'End') return;
      e.preventDefault();
      const next =
        k === 'Home' ? 0 : k === 'End' ? ACTS.length - 1 : (i + (k === 'ArrowRight' ? 1 : ACTS.length - 1)) % ACTS.length;
      select(next);
      buttons[next]!.focus();
    });
    tablist.append(b);
    return b;
  });

  function select(index: number): void {
    ACTS.forEach((act, i) => {
      const on = i === index;
      buttons[i]!.setAttribute('aria-selected', on ? 'true' : 'false');
      buttons[i]!.tabIndex = on ? 0 : -1;
      panels[i]!.hidden = !on;
      if (on && !rendered.has(act.id)) {
        rendered.add(act.id);
        act.render(panels[i]!);
      }
    });
  }

  nav.append(tablist);
  main.append(...endOfMain);
  select(0);
  const frag = document.createDocumentFragment();
  frag.append(nav, main);
  return el('div', {}, [frag]);
}

function mount(): void {
  const app = document.getElementById('app');
  if (!app) throw new Error('#app is missing');
  clear(app);
  // Further reading, Related demos and the scripture footer follow #app in
  // index.html, in the same .page-column.
  // The plain-language intro stays before the strip, as in the shared layout's
  // model; the scope notes and the reference disclosures close <main>.
  app.append(
    hero(),
    intro(),
    tabs([scopeNotice(), negativeClaim(), learnerCheck(), failureReference(), parameters()])
  );

  // The callout, #challenge and shared programs open the Challenge's own tab.
  const challenge = el('section', { id: 'challenge' });
  document.getElementById('panel-challenge')!.append(challenge);
  mountSphinxMixChallenge(challenge, () => document.getElementById('tab-challenge')!.click());
}

mount();
