/**
 * Act 6 — Timing correlation. The climax, and the negative claim.
 *
 * Every packet here is a real Sphinx packet and every cryptographic check
 * really runs. The clock is simulated. With one sender and immediate
 * forwarding, an observer who cannot decrypt a single byte still traces every
 * packet's sender because there is only one candidate. Sender certainty
 * is a different question from matching individual input and output packets.
 */
import { button, clear, disclosure, el, kv, liveRegion, pill, slider, verdict } from './dom';
import { network } from './state';
import { DEFAULT_TRAFFIC, entropyBits, runTraffic, type TrafficConfig, type TrafficResult } from '../sphinx/traffic';

export function renderTiming(root: HTMLElement): void {
  clear(root);
  const config: TrafficConfig = { ...DEFAULT_TRAFFIC };
  let busy = false;

  root.append(
    el('h2', { text: 'Timing correlation' }),
    el('p', {
      text:
        'Packet checks and fixed lengths describe the packet format. In this traffic model, an observer sees every link and knows the scheduling rule. The entropy calculation tracks each delivered packet’s possible senders under the scheduler’s mixing rule. Each run keeps its own replay caches, separate from the Replay exercise.',
    })
  );

  root.append(el('p', {
    text: 'All packets start in a single batch. Their order at each first mix is randomized. Scheduling rounds track how mixes process, hold and forward the batch. The count can include a final idle round.',
  }));

  const controls = el('div', { class: 'controls' });
  const senders = slider('tc-senders', 'Senders', { min: 1, max: 8, value: config.senders }, (v) => {
    config.senders = v;
    retireResult();
  });
  const perSender = slider(
    'tc-packets',
    'Real messages per sender',
    { min: 1, max: 2, value: config.packetsPerSender },
    (v) => {
      config.packetsPerSender = v;
      retireResult();
    }
  );
  const cover = slider('tc-cover', 'Cover packets per real message', { min: 0, max: 2, value: config.coverPerReal }, (v) => {
    config.coverPerReal = v;
      retireResult();
  });
  const strategy = el('select', { id: 'tc-strategy' }) as HTMLSelectElement;
  strategy.append(
    el('option', { value: 'immediate', text: 'Forward immediately', selected: true }),
    el('option', { value: 'pool', text: 'Pool mix (hold, then flush)' })
  );
  strategy.addEventListener('change', () => {
    config.strategy = strategy.value as TrafficConfig['strategy'];
    threshold.input.disabled = config.strategy === 'immediate';
    retireResult();
  });
  const threshold = slider(
    'tc-threshold',
    'Pool size before flush',
    { min: 2, max: 8, value: config.poolThreshold },
    (v) => {
      config.poolThreshold = v;
      retireResult();
    }
  );
  threshold.input.disabled = true;

  controls.append(
    senders.field,
    perSender.field,
    cover.field,
    el('div', { class: 'field' }, [el('label', { for: 'tc-strategy', text: 'Mix strategy' }), strategy]),
    threshold.field
  );

  const runBtn = button('Run the network', () => void run(), { class: 'btn btn-primary', id: 'tc-run' });
  const presetA = button(
    'Preset: one sender, immediate',
    () => {
      applyPreset({ senders: 1, packetsPerSender: 2, coverPerReal: 0, strategy: 'immediate', poolThreshold: 4 });
    },
    { class: 'btn', id: 'tc-preset-neg' }
  );
  const presetB = button(
    'Preset: eight senders, pool of 6',
    () => {
      applyPreset({ senders: 8, packetsPerSender: 2, coverPerReal: 1, strategy: 'pool', poolThreshold: 6 });
    },
    { class: 'btn', id: 'tc-preset-crowd' }
  );
  const actions = el('div', { class: 'controls' }, [runBtn, presetA, presetB]);
  const status = el('p', { class: 'status-line', id: 'tc-status', role: 'status' });
  const out = liveRegion('tc-out');
  root.append(controls, actions, status, out);

  function retireResult(): void {
    clear(out);
    status.textContent = 'Settings changed. Run the network to measure them.';
  }

  function applyPreset(p: Partial<TrafficConfig>): void {
    if (busy) return;
    Object.assign(config, p);
    senders.setValue(config.senders);
    perSender.setValue(config.packetsPerSender);
    cover.setValue(config.coverPerReal);
    threshold.setValue(config.poolThreshold);
    strategy.value = config.strategy;
    threshold.input.disabled = config.strategy === 'immediate';
    void run();
  }

  async function run(): Promise<void> {
    if (busy) return;
    setBusy(true);
    clear(out);
    status.textContent = 'Building real Sphinx packets…';
    try {
      const result = await runTraffic({ ...config }, network, undefined, (built, total) => {
        status.textContent = `Building real Sphinx packets… ${built} of ${total}`;
      });
      status.textContent = `${result.injected} packet${result.injected === 1 ? " was" : "s were"} queued at the first mixes before round 1. The scheduler ran for ${result.rounds} round${result.rounds === 1 ? '' : 's'}.`;
      render(result);
    } catch {
      status.textContent = 'The network run did not finish. Run it again to measure these settings.';
    } finally {
      setBusy(false);
    }
  }

  function setBusy(value: boolean): void {
    busy = value;
    for (const action of [runBtn, presetA, presetB]) {
      if (value) action.setAttribute('aria-disabled', 'true');
      else action.removeAttribute('aria-disabled');
    }
    for (const control of [strategy, senders.input, perSender.input, cover.input]) {
      control.disabled = value;
    }
    threshold.input.disabled = value || config.strategy === 'immediate';
  }

  function render(r: TrafficResult): void {
    clear(out);
    if (r.delivered.length === 0) {
      const summary = el('div', { class: 'card' }, [
        el('h3', { text: 'No packets delivered' }),
        kv([
          ['Delivered', `0 of ${r.injected} packets`],
          ['Still held in a pool', String(r.stranded)],
        ]),
        verdict('info', ['No delivered packet was available for an entropy calculation.']),
      ]);
      if (r.stranded > 0) {
        summary.append(el('p', { text: 'This run ended with packets still in pools. The model keeps a partial pool closed until it reaches the threshold.' }));
      }
      if (!r.cryptoAllGreen) {
        summary.append(verdict('fail', ['At least one packet check failed.']));
      }
      out.append(summary);
      return;
    }

    const ceiling = Math.log2(r.config.senders);
    const allSendersCertain = r.fullyTraced === r.delivered.length;

    // --- the meter -------------------------------------------------------
    const meterCard = el('div', { class: 'card reveal' });
    meterCard.append(el('h3', { text: 'Anonymity-set entropy' }));
    const fill = el('div', {
      class: `meter-fill${r.meanEntropyBits === 0 ? ' meter-fill-zero' : ''}`,
      style: `width:${ceiling > 0 ? Math.max(1.5, (r.meanEntropyBits / ceiling) * 100) : 1.5}%`,
    });
    meterCard.append(
      el(
        'div',
        {
          class: 'meter',
          role: 'img',
          'aria-label': `Anonymity-set entropy ${r.meanEntropyBits.toFixed(2)} bits of a possible ${ceiling.toFixed(2)} bits`,
        },
        [fill]
      )
    );
    meterCard.append(
      kv([
        ['Mean entropy H', `${r.meanEntropyBits.toFixed(3)} bits (ceiling for ${r.config.senders} sender${r.config.senders === 1 ? '' : 's'}: ${ceiling.toFixed(3)})`],
        ['Effective anonymity set 2^H', `${r.effectiveSetSize.toFixed(2)} of ${r.config.senders}`],
        ['Lowest entropy among deliveries', `${r.minEntropyBits.toFixed(3)} bits`],
        ['Delivered', `${r.delivered.length} of ${r.injected} packets`],
        ['Still held in a pool', String(r.stranded)],
      ])
    );
    meterCard.append(
      el('p', {}, [
        r.cryptoAllGreen
          ? pill('ok', 'ALL PERFORMED PACKET CHECKS PASSED')
          : pill('bad', 'A CRYPTOGRAPHIC CHECK FAILED'),
        ' ',
        allSendersCertain ? pill('bad', 'SENDER CERTAIN FOR EVERY DELIVERY') : pill('ok', `${r.delivered.length - r.fullyTraced} DELIVERIES WITH UNCERTAIN SENDERS`),
      ])
    );

    meterCard.append(
      allSendersCertain
        ? verdict('alarm', [
            el('strong', { text: 'The model identifies a sender for every delivery. ' }),
            'Each delivery assigns all sender probability to one person. This measure leaves open which of that person’s messages produced a particular arrival.',
          ])
        : verdict('info', [
            `The geometric mean effective size is ${r.effectiveSetSize.toFixed(2)}. It is the number of equally likely senders that would give the displayed mean entropy. The table reports uncertainty for individual deliveries.`,
          ])
    );
    out.append(meterCard);

    // --- what the observer wrote down ------------------------------------
    const traceCard = el('div', { class: 'card' });
    traceCard.append(el('h3', { text: 'Simulated deliveries' }));
    const table = el('table');
    table.append(
      el('caption', {
        text: 'The true sender is a simulator annotation. H and effective size summarize the modeled observer’s uncertainty about each delivery.',
      })
    );
    const head = el('tr');
    for (const h of ['Packet', 'True sender (simulation)', 'Route', 'H (bits)', 'Effective size (2^H)', 'Sender certainty']) {
      head.append(el('th', { scope: 'col', text: h }));
    }
    table.append(el('thead', {}, [head]));
    const body = el('tbody');
    r.delivered.slice(0, 14).forEach((d, i) => {
      const h = entropyBits(d.posterior);
      const tr = el('tr');
      tr.append(el('th', { scope: 'row', text: `#${i + 1}${d.isCover ? ' (cover)' : ''}` }));
      tr.append(el('td', { text: r.senderNames[d.senderIndex] ?? '?' }));
      tr.append(el('td', { text: d.route.join(' → ') }));
      tr.append(el('td', { class: 'num', text: h.toFixed(2) }));
      tr.append(el('td', { class: 'num', text: Math.pow(2, h).toFixed(2) }));
      tr.append(el('td', {}, [h === 0 ? pill('bad', 'CERTAIN') : pill('ok', 'UNCERTAIN')]));
      body.append(tr);
    });
    table.append(body);
    traceCard.append(
      el('div', { class: 'table-wrap', tabindex: '0', role: 'region', 'aria-label': 'Simulated deliveries and modeled sender uncertainty' }, [table])
    );
    if (r.delivered.length > 14) {
      traceCard.append(el('p', { class: 'status-line', text: `Showing the first 14 of ${r.delivered.length} delivered packets.` }));
    }
    out.append(traceCard);

    out.append(
      disclosure('How the entropy is computed, and what it does not model', [
        el('p', {
          text: 'The adversary is a global passive observer: it sees every packet on every link with a timestamp, including the sender-to-first-mix and last-mix-onward links, and it knows each mix’s flushing rule. The model gives the observer no mix private keys and assumes the packet bytes supply no links. The calculation averages sender probabilities at each flush. It leaves open what a full analysis of the observed routes could infer.',
        }),
        el('p', {
          text: 'A threshold mix in this model releases its t inputs in uniformly random order. Each output takes the average of the inputs’ sender distributions. H = −Σ p log₂ p measures uncertainty over those probabilities. See Serjantov and Danezis (PET 2002), Definition 2. The effective size 2^H can be fractional even when the number of possible senders is an integer.',
        }),
        el('p', {
          text: 'What it does NOT model, because pretending otherwise would be the dishonesty this lab is about: long-term intersection and statistical disclosure attacks across many rounds, active attacks such as n−1 flooding, fingerprinting outside the mixnet, and any adversary able to inject or delay. The result is conditional on this model’s observation and scheduling assumptions.',
        }),
        el('p', {
          text: 'Cover packets can change which pools fill and which sender distributions are mixed. This model reports the delivered sample and its entropy. It does not measure long-term protection from cover traffic.',
        }),
      ])
    );
  }

  // The arrival state is the negative claim's own fixture: one sender,
  // immediate forwarding. It renders as an ALARM on purpose.
  void run();
}
