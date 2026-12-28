/**
 * Act 1 — Build a path.
 *
 * The headline mechanism, shown rather than asserted: the header is
 * constructed FROM THE INSIDE OUT. Each step wraps one more layer around the
 * block only the last mix can read, and the total length does not move.
 */
import { el, button, clear, hexDump, kv, liveRegion, pill, verdict, disclosure } from './dom';
import { network } from './state';
import { pathOf } from '../sphinx/network';
import { createPacket, type PacketBuild } from '../sphinx/packet';
import { tailPadLength } from '../sphinx/header';
import { MAX_MESSAGE_LEN } from '../sphinx/payload';
import { randomBytes, toHex } from '../sphinx/bytes';
import { ALPHA_LEN, BETA_LEN, GAMMA_LEN, HEADER_LEN, KAPPA, MAX_HOPS, PAYLOAD_LEN } from '../sphinx/params';

const PATH = ['Mix A', 'Mix B', 'Mix C'] as const;

export function renderBuild(root: HTMLElement): void {
  clear(root);
  let build: PacketBuild | null = null;
  let step = 0;
  let builtMessage = '';

  root.append(
    el('h2', { text: 'Build a path' }),
    el('p', {
      text:
        'A sender picks three mixes and writes one routing instruction for each. The instruction for the LAST mix is written first, and every earlier one is wrapped around it — so the header is built from the last mix outward. Build the packet once, then use Next and Back to inspect its calculated layers in that order. The Peel panel creates its own three-hop sample. Your message stays in Build.',
    })
  );

  const controls = el('div', { class: 'controls' });
  const msgInput = el('textarea', {
    id: 'build-msg',
    rows: 2,
    text: 'the pool flushes at midnight',
    'aria-describedby': 'build-msg-note',
  });
  const encoder = new TextEncoder();
  const messageNote = el('p', { id: 'build-msg-note', class: 'status-line' });
  controls.append(
    el('div', { class: 'field' }, [
      el('label', { for: 'build-msg', text: 'Message' }),
      msgInput,
      messageNote,
    ]),
    button('Build the packet', () => rebuild(), { class: 'btn btn-primary', id: 'build-run' }),
    button('‹ Back', () => setStep(step - 1), { class: 'btn', id: 'build-back' }),
    button('Next ›', () => setStep(step + 1), { class: 'btn', id: 'build-next' })
  );
  const progress = liveRegion('build-progress', 'status-line');
  const out = el('div', { id: 'build-out' });
  root.append(controls, progress, out);

  const backBtn = controls.querySelector<HTMLButtonElement>('#build-back')!;
  const nextBtn = controls.querySelector<HTMLButtonElement>('#build-next')!;
  const shortenMessage = `Shorten the message to at most ${MAX_MESSAGE_LEN} bytes before building.`;

  function updateMessageNote(): void {
    const length = encoder.encode(msgInput.value).length;
    const overLimit = length > MAX_MESSAGE_LEN;
    msgInput.setAttribute('aria-invalid', String(overLimit));
    messageNote.textContent = `${length} of ${MAX_MESSAGE_LEN} UTF-8 bytes. ` +
      (overLimit ? shortenMessage : 'Line breaks are included as LF bytes.');
  }

  function rebuild(): void {
    step = 0;
    const messageBytes = encoder.encode(msgInput.value);
    if (messageBytes.length > MAX_MESSAGE_LEN) {
      build = null;
      render();
      msgInput.focus();
      return;
    }
    try {
      const path = pathOf(network, PATH);
      build = createPacket(path, messageBytes, randomBytes(KAPPA));
    } catch {
      build = null;
      render('Could not build a fresh packet. Try Build the packet again.');
      return;
    }
    builtMessage = msgInput.value;
    render();
  }

  msgInput.addEventListener('input', () => {
    updateMessageNote();
    if (build && msgInput.value === builtMessage) return;
    build = null;
    step = 0;
    render();
  });

  function setStep(next: number): void {
    if (!build) return;
    const focusedControl = document.activeElement;
    step = Math.max(0, Math.min(PATH.length, next));
    render();
    if (focusedControl === nextBtn && nextBtn.disabled) {
      out.querySelector<HTMLElement>('#build-result')?.focus();
    } else if (focusedControl === backBtn && backBtn.disabled) {
      nextBtn.focus();
    }
  }

  function render(buildError?: string): void {
    clear(out);
    if (!build) {
      backBtn.disabled = true;
      nextBtn.disabled = true;
      const length = encoder.encode(msgInput.value).length;
      const problem = buildError ?? (length > MAX_MESSAGE_LEN
        ? `The message is ${length} UTF-8 bytes. ${shortenMessage}`
        : undefined);
      progress.replaceChildren(problem
        ? verdict('fail', [problem])
        : el('p', { class: 'status-line', text: 'Message changed. Build the packet to inspect its layers.' }));
      return;
    }
    const b = build;
    const nu = PATH.length;
    progress.textContent = `Step ${step} / ${nu}`;
    backBtn.disabled = step === 0;
    nextBtn.disabled = step === nu;

    // The path, with the layer being written highlighted.
    const row = el('div', { class: 'hoprow' });
    PATH.forEach((name, i) => {
      // Step 1 writes the innermost block (hop nu-1); step k writes hop nu-k.
      const writing = step > 0 && i === nu - step;
      const written = step > 0 && i > nu - step;
      row.append(
        el(
          'div',
          {
            class: `hopnode${writing ? ' hopnode-active' : written ? ' hopnode-done' : ''}`,
          },
          [
            el('span', { class: 'hopnode-title', text: name }),
            el('span', {
              class: 'hopnode-meta',
              text: `id ${toHex(pathOf(network, [name])[0]!.id).slice(0, 8)}…`,
            }),
            writing ? el('span', { class: 'hopnode-meta', text: 'inspecting this layer' }) : null,
            written && !writing ? el('span', { class: 'hopnode-meta', text: 'layer sealed' }) : null,
          ]
        )
      );
    });
    out.append(row);

    if (step === 0) {
      out.append(
        verdict('info', [
          'The packet has been built. Press ',
          el('strong', { text: 'Next' }),
          ` to inspect the innermost layer — the one only ${PATH[nu - 1]} can read.`,
        ])
      );
      out.append(
        el('p', {
          class: 'stack-note',
          text: `To build these layers, the sender starts from one random scalar and derives a separate shared secret for each mix. Mix A uses s₀, Mix B uses s₁, and Mix C uses s₂.`,
        })
      );
      return;
    }

    const hop = nu - step; // which hop's layer this step writes
    const card = el('div', { class: 'card reveal' });
    card.append(
      el('h3', { text: `Layer ${step}: the routing block for ${PATH[hop]}` }),
      el('p', {
        text:
          hop === nu - 1
            ? `The innermost block. The END marker, delivery identifier and zero padding are XORed with the start of this hop’s keystream. The filler is appended after that XOR. The sender computes it to match the bytes the preceding mixes append as they forward the packet.`
            : `Wrapped around the block above: ${PATH[hop + 1]}'s routing id, the MAC γ${sub(hop + 1)} that ${PATH[hop + 1]} will check, and the first ${BETA_LEN - 2 * KAPPA} bytes of the inner block — then XORed with ρ(h_ρ(s${sub(hop)})).`,
      })
    );

    const beta = b.build.betas[hop]!;
    const gamma = b.build.gammas[hop]!;
    const filler = b.build.fillers[hop]!;
    card.append(
      kv([
        [`Shared secret s${sub(hop)}`, `${toHex(b.build.sharedSecrets[hop]!).slice(0, 32)}…`],
        [`Routing block β${sub(hop)}`, `${beta.length} bytes`],
        [`MAC γ${sub(hop)}`, `${toHex(gamma)} (${gamma.length} bytes)`],
        ...(hop === nu - 1 ? [['Zero padding', `${tailPadLength(nu)} bytes`] as [string, string]] : []),
        [
          `Filler φ${sub(hop)}`,
          filler.length === 0 ? '0 bytes (the first mix has no preceding hops)' : `${filler.length} bytes`,
        ],
      ])
    );
    card.append(el('h4', { text: `β${sub(hop)} — first 96 bytes` }));
    card.append(hexDump(beta, { label: `routing block for ${PATH[hop]}` }));
    card.append(
      el('p', { class: 'status-line' }, [
        'Length after this layer: ',
        pill('ok', `β = ${beta.length} B`),
        ' ',
        pill('neutral', `header = ${HEADER_LEN} B`),
        ' — unchanged, and it will stay unchanged for the rest of the build.',
      ])
    );
    out.append(card);

    if (step === nu) {
      out.append(
        el('h3', { id: 'build-result', tabindex: -1, text: 'Header complete' }),
        verdict('pass', [
          'In this example, the sender would transmit ',
          el('code', { text: `(α₀, β₀, γ₀)` }),
          ` — ${HEADER_LEN} bytes — plus a ${PAYLOAD_LEN}-byte payload, to ${PATH[0]}.`,
        ])
      );
      out.append(
        kv([
          ['α₀ (group element)', toHex(b.packet.header.alpha)],
          ['γ₀ (MAC, 16 B)', toHex(b.packet.header.gamma)],
          ['Message in the payload', `${new DataView(b.plaintext.buffer, b.plaintext.byteOffset, b.plaintext.length).getUint16(KAPPA)} UTF-8 bytes`],
          ['Teaching packet size', `${HEADER_LEN + PAYLOAD_LEN} bytes before network headers`],
        ])
      );
      out.append(
        disclosure('Why the routing block is (2r + 1)·κ bytes', [
          el('p', {
            text: `r is the maximum path length — ${MAX_HOPS} here — and κ is the security parameter, ${KAPPA} bytes. The routing block is (2r + 1)·κ = ${BETA_LEN} bytes, the MAC is κ = ${GAMMA_LEN} bytes, and the group element is ${ALPHA_LEN} bytes. The three fields together make the ${HEADER_LEN}-byte header.`,
          }),
          el('p', {
            text: `At a forwarding hop, the first 2κ bytes after unwrapping are the next mix’s ID and MAC. The mix removes them and appends 2κ keystream bytes, keeping the forwarded block the same size. At the last hop, those first 2κ bytes hold the END marker and delivery ID. That hop delivers the payload instead of forwarding the header.`,
          }),
        ])
      );
    }
  }

  updateMessageNote();
  rebuild();
}

/** Unicode subscript digits, so s₀/β₁/γ₂ read as they do in the paper. */
function sub(n: number): string {
  return String(n)
    .split('')
    .map((d) => '₀₁₂₃₄₅₆₇₈₉'[Number(d)] ?? d)
    .join('');
}
