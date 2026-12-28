/**
 * Act 3 — Fixed length.
 *
 * Add a fourth hop, add a fifth. Nothing about the packet changes size. The
 * panel shows WHY: the routing block is partly real instructions and partly
 * filler, and the filler grows by exactly as much as the zero padding shrinks.
 */
import { button, clear, disclosure, el, hexDump, kv, liveRegion, pill, verdict } from './dom';
import { network } from './state';
import { pathOf, MIX_NAMES } from '../sphinx/network';
import { createPacket, serialize } from '../sphinx/packet';
import { randomBytes } from '../sphinx/bytes';
import { BETA_LEN, HEADER_LEN, KAPPA, MAX_HOPS, PACKET_LEN, PAYLOAD_LEN } from '../sphinx/params';

export function renderLength(root: HTMLElement): void {
  clear(root);
  let hops = 3;

  root.append(
    el('h2', { text: 'Fixed length' }),
    el('p', {
      text:
        'A shrinking packet could reveal its route position through its length. The classroom format keeps the header sized for the maximum path length. A three-hop packet and a five-hop packet have the same byte count. The exit identifies its role from the END instruction. Rebuilding samples fresh packet randomness and keeps the relay keys for this page session.',
    })
  );

  const controls = el('div', { class: 'controls' });
  const select = el('select', { id: 'len-hops', 'aria-describedby': 'len-hops-help' }) as HTMLSelectElement;
  for (let n = 1; n <= MAX_HOPS; n++) {
    select.append(el('option', { value: n, text: `${n} hop${n === 1 ? '' : 's'}`, selected: n === 3 }));
  }
  select.addEventListener('change', () => {
    hops = Number(select.value);
    render();
  });
  controls.append(
    el('div', { class: 'field' }, [el('label', { for: 'len-hops', text: 'Path length' }), select]),
    button('Rebuild with fresh packet randomness', () => render(), { class: 'btn', id: 'len-rebuild' })
  );
  root.append(
    controls,
    el('p', {
      class: 'status-line',
      id: 'len-hops-help',
      text: `This control offers paths from 1 to ${MAX_HOPS} hops. The sender's header builder rejects a longer path with PATH_TOO_LONG because the chosen header size cannot hold its routing instructions.`,
    })
  );

  root.append(el('p', {
    id: 'length-boundary',
    text: 'Packet size alone cannot distinguish these route lengths. Traffic observations, such as when packets are sent and received, can still reveal information. The original zero padding also leaves a separate clue inside the exit’s decrypted routing block.',
  }));

  root.append(disclosure('Compare with Lightning’s v0 HTLC onion', [
    el('p', { id: 'lightning-packet-comparison' }, [
      `This lab’s ${PACKET_LEN.toLocaleString('en-US')}-byte teaching packet includes a ${BETA_LEN}-byte routing block and a ${KAPPA}-byte header MAC. ` +
        'Lightning’s v0 HTLC format puts a 1,300-byte routing-information field inside a 1,366-byte onion packet. ' +
        'The other fields are a one-byte version, a 33-byte compressed public key and a 32-byte outer HMAC. ' +
        'These are the onion packet sizes for the two formats. A network transmission can carry additional headers. ',
      el('a', {
        href: 'https://github.com/lightning/bolts/blob/master/04-onion-routing.md#packet-structure',
        text: 'Lightning BOLT #4, Packet Structure',
      }),
      '.',
    ]),
  ]));

  const route = el('div');
  const status = liveRegion('len-status');
  const out = el('div', { id: 'len-out' });
  root.append(route, status, out);

  let detailsOpen = false;

  function render(): void {
    detailsOpen = out.querySelector('details')?.open ?? detailsOpen;
    const names = MIX_NAMES.slice(0, hops);
    let sample: ReturnType<typeof createPacket>;
    try {
      sample = createPacket(pathOf(network, names), Uint8Array.of(0x41), randomBytes(KAPPA));
    } catch {
      route.replaceChildren();
      out.replaceChildren();
      status.replaceChildren(verdict('fail', [
        `Could not measure a ${hops}-hop packet. Rebuild with fresh packet randomness to try again.`,
      ]));
      return;
    }
    const { build, packet } = sample;
    const { alpha, beta, gamma } = packet.header;
    const headerBytes = alpha.length + beta.length + gamma.length;
    const payloadBytes = packet.payload.length;
    const packetBytes = serialize(packet).length;
    const matchesProfile = headerBytes === HEADER_LEN && payloadBytes === PAYLOAD_LEN &&
      packetBytes === PACKET_LEN && packetBytes === headerBytes + payloadBytes;
    const innerBeta = build.betas[hops - 1]!;
    const filler = build.fillers[hops - 1]!;
    const instructionBytes = BETA_LEN - filler.length;

    const row = el('div', { class: 'hoprow' });
    names.forEach((name) =>
      row.append(
        el('div', { class: 'hopnode' }, [
          el('span', { class: 'hopnode-title', text: name }),
          el('span', { class: 'hopnode-meta', text: 'β = ' + BETA_LEN + ' B' }),
        ])
      )
    );
    route.replaceChildren(row);

    status.replaceChildren(
      verdict(matchesProfile ? 'pass' : 'fail', [
        `Measured from the current sample: Header ${headerBytes} bytes · payload ${payloadBytes} bytes · packet ${packetBytes} bytes — for `,
        el('strong', { text: `${hops} hop${hops === 1 ? '' : 's'}` }),
        matchesProfile ? '. Select another route length to compare.' : '. These sizes disagree with the teaching profile.',
      ])
    );

    const card = el('div', { class: 'card reveal' });
    card.append(
      el('h3', { text: 'Inside the innermost routing block' }),
      el('p', {
        text: `The last mix receives a full ${BETA_LEN}-byte encrypted routing block. After removing its layer, the first ${2 * KAPPA} bytes give the END marker and delivery identifier. The rest is padding and filler. This teaching profile uses the original paper's zero-padding rule in this panel. Later research showed that the zero-padding boundary can reveal the route length to the exit (Kuhn, Beck and Strufe 2019, arXiv:1910.13772). The padding comparison uses random padding to remove that particular signal.`,
      })
    );

    // A proportional bar: real instructions versus filler.
    const bar = el('div', {
      class: 'meter',
      role: 'img',
      'aria-label': `Routing block composition at the last hop: ${instructionBytes} bytes of instructions and padding, ${filler.length} bytes of filler, of ${BETA_LEN} total`,
    });
    bar.append(
      el('div', {
        class: 'meter-fill',
        style: `width:${(instructionBytes / BETA_LEN) * 100}%`,
      })
    );
    card.append(bar);
    card.append(
      el('p', { class: 'legend' }, [
        el('span', { class: 'legend-item' }, [
          el('span', { class: 'legend-swatch', style: 'background:var(--accent)', 'aria-hidden': 'true' }),
          `instructions + padding: ${instructionBytes} B`,
        ]),
        el('span', { class: 'legend-item' }, [
          el('span', { class: 'legend-swatch', style: 'background:var(--bg)', 'aria-hidden': 'true' }),
          `filler φ: ${filler.length} B`,
        ]),
      ])
    );

    card.append(
      kv([
        ['Path length ν', String(hops)],
        ['Maximum r', String(MAX_HOPS)],
        ['Routing block β', `${beta.length} bytes = (2r + 1)·κ`],
        ['Filler φ (2·(ν−1)·κ)', `${filler.length} bytes`],
        ['MAC γ', `${gamma.length} bytes`],
        ['Group element α', `${alpha.length} bytes`],
      ])
    );

    if (filler.length > 0) {
      card.append(el('h4', { text: 'The filler, as it sits in the innermost block' }));
      card.append(hexDump(filler, { limit: filler.length, label: 'filler bytes in the block arriving at the exit' }));
      card.append(
        el('p', { class: 'status-line' }, [
          'The sender predicts these combined bytes ',
          pill('neutral', `${hops - 1} hop${hops === 2 ? '' : 's'} in advance`),
          ', using the shared secrets of the earlier mixes. Each forwarder appends 2κ bytes from its own keystream and XORs its keystream over any filler already in the block.',
        ])
      );
    } else {
      card.append(
        el('p', {
          class: 'status-line',
          text: 'A one-hop path needs no filler: no earlier mix has appended anything yet. The block is instructions and padding only — and it is still the full length.',
        })
      );
    }
    const details = disclosure('The filler recurrence, and why it has to be the sender that computes it', [
      el('p', {
        text: 'φ₀ is empty. φᵢ = (φᵢ₋₁ ‖ 0₂κ) ⊕ ρ(h_ρ(sᵢ₋₁))[(2(r−i)+3)κ … (2r+3)κ−1]. Each step appends 2κ zero bytes and XORs the tail of the previous hop’s keystream over the whole result. The slice endpoints are inclusive, as in the paper.',
      }),
      el('p', {
        text: 'The sender derives all the hop secrets while building the packet. Each mix uses its own secret to unwrap and forward one layer. The next hop’s MAC checks the whole routing block, including the filler produced by the preceding hops.',
      }),
      el('p', { text: 'The full routing block arriving at the exit, before the exit unwraps it. The sender XORs the END marker, delivery identifier and zero padding with the exit’s keystream, then appends the filler shown above.' }),
      hexDump(innerBeta, { limit: BETA_LEN, label: 'routing block arriving at the exit' }),
    ]);
    details.open = detailsOpen;
    out.replaceChildren(card, details);
  }

  render();
}
