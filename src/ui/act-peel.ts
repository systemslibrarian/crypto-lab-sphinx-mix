/**
 * Act 2 — Peel.
 *
 * One hop at a time: derive the shared secret, check the header MAC, unwrap
 * the routing block, blind the group element, forward. The measurement panel
 * is the point of the act — input versus output as a Hamming distance and a
 * byte distribution, NOT as "they share no bytes", which is both false and
 * flaky (two pseudorandom 176-byte strings coincide at ~0.69 positions).
 */
import { button, clear, disclosure, el, hexDump, histogram, kv, verdict } from './dom';
import { network } from './state';
import { pathOf, directory } from '../sphinx/network';
import { processPacket, type MixResult } from '../sphinx/mix';
import { clonePacket, createPacket, type SphinxPacket } from '../sphinx/packet';
import {
  byteHistogram,
  chiSquaredUniform,
  equalBytes,
  hammingDistance,
  randomBytes,
  sharedByteCount,
  toHex,
} from '../sphinx/bytes';
import { BETA_LEN, KAPPA, PAYLOAD_LEN } from '../sphinx/params';
import { MAX_MESSAGE_LEN, unpadMessage } from '../sphinx/payload';

const PATH = ['Mix A', 'Mix B', 'Mix C'] as const;
const SAMPLE_MESSAGE = 'meet at the docks';
const SAMPLE_BYTES = new TextEncoder().encode(SAMPLE_MESSAGE);

export function renderPeel(root: HTMLElement): void {
  clear(root);
  let packet: SphinxPacket | null = null;
  let latest: MixResult | null = null;
  let expectedIdentifier: Uint8Array | null = null;
  let hop = -1;

  root.append(
    el('h2', { text: 'Peel' }),
    el('p', { text: 'This panel creates its own three-hop sample, separate from the Build panel.' }),
    el('p', {
      text:
        'Each mix derives its hop secret, checks the routing-block MAC and reads one instruction. A forwarding mix gets the next hop and blinds the group element. An exit sees END and the delivery identifier, so it knows it is last. The fixed packet size alone tells a relay neither the full route nor the original sender’s identity.',
    }),
    el('p', {
      text: 'Peel checks each relay’s replay cache without recording new tags.',
    })
  );

  const controls = el('div', { class: 'controls' });
  controls.append(
    button('New packet', () => reset(), { class: 'btn btn-primary', id: 'peel-new' }),
    button('Peel one hop', () => advance(), { class: 'btn', id: 'peel-step' })
  );
  const progress = el('p', { class: 'status-line', id: 'peel-progress', role: 'status' });
  const out = el('div', { id: 'peel-out' });
  root.append(controls, progress, out);
  const stepBtn = controls.querySelector<HTMLButtonElement>('#peel-step')!;

  function reset(): void {
    latest = null;
    hop = -1;
    try {
      const identifier = randomBytes(KAPPA);
      const built = createPacket(pathOf(network, PATH), SAMPLE_BYTES, identifier);
      packet = clonePacket(built.packet);
      expectedIdentifier = identifier;
    } catch {
      packet = null;
      expectedIdentifier = null;
    }
    render();
  }

  function advance(): void {
    if (!packet || hop >= PATH.length - 1) return;
    const stepHadFocus = document.activeElement === stepBtn;
    const mix = network.mixes.find((m) => m.name === PATH[hop + 1])!;
    latest = processPacket(mix, packet, directory(network), false);
    hop += 1;
    packet = latest.kind === 'forward' ? latest.packet : null;
    render();
    if (stepHadFocus && stepBtn.disabled) out.querySelector<HTMLElement>('#peel-result')?.focus();
  }

  function render(): void {
    clear(out);
    stepBtn.disabled = !packet || hop >= PATH.length - 1;
    if (!expectedIdentifier) {
      const message = 'Could not build a fresh sample. Try New packet again.';
      progress.textContent = message;
      out.append(verdict('fail', [message]));
      return;
    }
    const hopLabel = `Hop ${hop + 1} / ${PATH.length}`;

    const row = el('div', { class: 'hoprow' });
    PATH.forEach((name, i) => {
      const done = i <= hop;
      row.append(
        el('div', { class: `hopnode${i === hop ? ' hopnode-active' : done ? ' hopnode-done' : ''}` }, [
          el('span', { class: 'hopnode-title', text: name }),
          el('span', { class: 'hopnode-meta', text: done ? 'peeled' : 'not reached' }),
        ])
      );
    });
    out.append(row, kv([
      ['Expected sample message', SAMPLE_MESSAGE],
      ['Expected delivery identifier', toHex(expectedIdentifier)],
    ]));

    if (hop < 0) {
      progress.textContent = 'At the sender — no hop taken yet';
      out.append(
        verdict('info', ['Press ', el('strong', { text: 'Peel one hop' }), ' to run the first mix.'])
      );
      return;
    }

    if (latest?.kind === 'drop') {
      progress.textContent = `${hopLabel}: The relay discarded the packet (${latest.code}).`;
      const result = verdict('fail', [`Packet discarded: ${latest.code}.`]);
      result.id = 'peel-result';
      result.tabIndex = -1;
      out.append(result);
      return;
    }
    if (!latest) return;
    const t = latest.trace;
    const card = el('div', { class: 'card reveal' });
    card.append(el('h3', { text: `${t.mixName} processes the packet` }));
    card.append(
      kv([
        ['1. Derive s = α^x', `${toHex(t.secret).slice(0, 40)}…`],
        ['2. Recompute γ over β', toHex(t.gammaComputed)],
        ['   γ carried in the header', toHex(t.gammaIn)],
        [
          '3. Replay tag h_τ(s)',
          `${toHex(t.replayTag).slice(0, 24)}… (${t.replayed ? 'already seen' : 'not seen before'})`,
        ],
        [
          '4. Blinding factor b',
          t.blinding ? `${t.blinding.slice(0, 24)}… (mod ℓ)` : 'not computed — this is the exit',
        ],
      ])
    );
    card.append(
      t.macOk
        ? verdict('pass', ['MAC verified — this routing block passed the check under the hop secret.'])
        : verdict('fail', ['HMAC_FAIL — the routing block was modified in flight.'])
    );
    card.append(
      el('p', { class: 'status-line' }, [
        'Next hop: ',
        el('code', {
          text:
            t.routedTo && toHex(t.routedTo) === '0'.repeat(2 * KAPPA)
              ? 'END — this mix is the exit'
              : t.routedTo
                ? toHex(t.routedTo)
                : '(none)',
        }),
      ])
    );
    out.append(card);

    if (latest.kind === 'deliver') {
      const delivery = unpadMessage(latest.payload);
      const identifierMatches = equalBytes(latest.identifier, expectedIdentifier);
      out.append(
        el('h3', { id: 'peel-result', tabindex: -1, text: 'Routing completed at the exit' }),
        kv([['Delivery identifier', toHex(latest.identifier)]])
      );
      if (delivery.message === null) {
        progress.textContent = `${hopLabel}: ${t.mixName} reached the exit, but the payload format was rejected.`;
        out.append(verdict('fail', [`Payload format rejected: ${delivery.detail}.`]));
      } else {
        const messageMatches = equalBytes(delivery.message, SAMPLE_BYTES);
        progress.textContent = `${hopLabel}: ${t.mixName} delivered the sample. ` +
          (identifierMatches && messageMatches
            ? `The identifier and ${SAMPLE_BYTES.length} message bytes match.`
            : 'The identifier or message bytes differ.');
        out.append(
          kv([['Recovered message', new TextDecoder('utf-8', { ignoreBOM: true }).decode(delivery.message)]]),
          verdict(identifierMatches && messageMatches ? 'pass' : 'fail', [
            identifierMatches && messageMatches
              ? `The delivery identifier and all ${SAMPLE_BYTES.length} message bytes match this sample.`
              : 'The recovered identifier or message bytes differ from this sample.',
          ])
        );
      }
      out.append(el('p', {
        text: `END is a routing instruction. The separate payload checks require exactly ${PAYLOAD_LEN} bytes, ` +
          `a ${KAPPA}-byte zero prefix, and a declared message length of at most ${MAX_MESSAGE_LEN} bytes. ` +
          'They do not authenticate the message.',
      }));
      return;
    }
    progress.textContent = `${hopLabel}: ${t.mixName} forwarded the packet.`;
    if (!t.betaOut) return;

    // ---- the measurement panel ------------------------------------------
    const bits = BETA_LEN * 8;
    const distance = hammingDistance(t.betaIn, t.betaOut);
    const shared = sharedByteCount(t.betaIn, t.betaOut);
    const expectedShared = BETA_LEN / 256;
    const counts = byteHistogram(t.betaOut);
    const chi = chiSquaredUniform(counts);

    const panel = el('div', { class: 'card reveal' });
    panel.append(
      el('h3', { text: 'What an observer sees: input block versus output block' }),
      el('div', { class: 'grid2' }, [
        el('div', {}, [
          el('h4', { text: `β going in (${t.betaIn.length} bytes)` }),
          hexDump(t.betaIn, { limit: t.betaIn.length, label: `${t.mixName} input routing block` }),
        ]),
        el('div', {}, [
          el('h4', { text: `β coming out (${t.betaOut.length} bytes), compared byte by byte` }),
          hexDump(t.betaOut, { limit: t.betaOut.length, against: t.betaIn, label: `${t.mixName} output routing block` }),
        ]),
      ]),
      el('p', { class: 'legend' }, [
        el('span', { class: 'legend-item' }, [
          el('span', { class: 'legend-swatch', style: 'background:var(--accent)', 'aria-hidden': 'true' }),
          'byte changed',
        ]),
        el('span', { class: 'legend-item' }, [
          el('span', { class: 'legend-swatch', style: 'background:var(--bad)', 'aria-hidden': 'true' }),
          'byte unchanged (underlined) — a diagnostic, not a linking test',
        ]),
      ])
    );

    panel.append(
      el('p', { text: 'The counts use every byte displayed above. The expected counts use the independent uniform-byte reference model.' }),
      kv([
        [
          'Hamming distance',
          `${distance} of ${bits} bits (${((distance / bits) * 100).toFixed(1)}%) — expected ${bits / 2}`,
        ],
        [
          'Bytes that happen to match',
          `${shared} of ${BETA_LEN} — expected about ${expectedShared.toFixed(2)}`,
        ],
        ['χ² of the output byte distribution', `${chi.toFixed(1)} on 15 d.f.`],
      ])
    );
    panel.append(el('h4', { text: 'Byte-value distribution of the output block' }));
    panel.append(histogram(counts, 'output routing block byte distribution, 16 bins'));
    panel.append(
      el('p', {
        class: 'status-line',
        text: `Every bin holds about ${(BETA_LEN / 16).toFixed(0)} bytes in the uniform reference model. Hamming distance and this marginal histogram are diffusion/format diagnostics only: they cannot establish computational unlinkability or rule out exploitable correlation.`,
      })
    );
    panel.append(
      disclosure('Why not just say "they share no bytes"?', [
        el('p', {
          text: `Because it is false. Two independent pseudorandom strings agree at any given byte position with probability 1/256, so over ${BETA_LEN} bytes you expect ${expectedShared.toFixed(2)} coincidental matches and see at least one about half the time. A demo that asserted zero shared bytes would be teaching a claim that is wrong, and a test that asserted it would fail roughly every other run.`,
        }),
        el('p', {
          text: 'Computational unlinkability concerns adversarial linking advantage under a specified model and assumptions; these measurements do not prove it. A public fixed XOR mask with half its bits set changes half the bits and preserves uniform marginals, yet is perfectly invertible and linkable.',
        }),
      ])
    );
    panel.append(el('p', { text: 'Research scope: PoPETs 2024(4), Scherer–Weis–Strufe, proves an adapted Sphinx construction under Gap Diffie–Hellman (GDH), distinguishing service and integrated models and reply/nymserver handling. This lab is forward-only; it neither inherits that theorem automatically nor demonstrates the paper’s reply-path attack.' }));
    panel.append(el('a', { href: 'https://petsymposium.org/popets/2024/popets-2024-0140.php', text: '2024 Sphinx analysis and construction' }));
    out.append(panel);

    if (hop === PATH.length - 1) {
      out.append(verdict('info', ['Path complete. Every check passed at every hop.']));
    }
  }

  reset();
}
