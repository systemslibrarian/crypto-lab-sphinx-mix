/**
 * Challenge game: say how each transmission ends, and which mix refuses it.
 *
 * Every game has three packets, five mixes with an empty memory, and eight transmissions. An attacker
 * sends recorded copies into the network, some of them with one changed bit, and now and then a mix
 * restarts and forgets. The student predicts the ending of each transmission. Then the lab builds
 * real packets and sends them through its own mixes, one after the other.
 */
import type { StudentGame } from 'crypto-lab-hidden-bit/experiments';

import { equalBytes, randomBytes } from '../sphinx/bytes';
import type { FailureCode } from '../sphinx/errors';
import { processPacket } from '../sphinx/mix';
import { createNetwork, directory, MIX_NAMES, pathOf } from '../sphinx/network';
import { createPacket, type PacketBuild, type SphinxPacket } from '../sphinx/packet';
import { KAPPA } from '../sphinx/params';
import { unpadMessage } from '../sphinx/payload';
import { tamperedCopy } from '../ui/tamper';
import { createScenarioGame, pick, randomBelow, shuffled, type Outcome, type ScenarioRules } from './scenario-game';

export type MixName = (typeof MIX_NAMES)[number];
export const PACKETS = ['P1', 'P2', 'P3'] as const;
export const CASES = 8;
const PARTS = ['beta', 'gamma', 'payload'] as const;

export interface Transmission {
  readonly packet: string;
  /** The mix that gets the copy first. */
  readonly start: MixName;
  /** One bit of this part is changed just before the packet reaches the mix `before`. */
  readonly change: { readonly part: (typeof PARTS)[number]; readonly before: MixName } | null;
  /** These mixes restart just before this transmission and lose their memory. */
  readonly forget: readonly MixName[];
}

export interface Scenario {
  readonly paths: { readonly [packet: string]: readonly MixName[] };
  readonly transmissions: readonly Transmission[];
}

type Code = Extract<FailureCode, 'HMAC_FAIL' | 'REPLAY_DETECTED'>;
export type Ending = 'delivered' | 'format rejected' | `${Code} at ${MixName}`;
type Kind = 'delivered' | 'format rejected' | Code;
export const KINDS: readonly Kind[] = ['delivered', 'format rejected', 'HMAC_FAIL', 'REPLAY_DETECTED'];
export const ENDINGS: readonly Ending[] = [
  'delivered',
  'format rejected',
  ...(['HMAC_FAIL', 'REPLAY_DETECTED'] as const).flatMap((code) => MIX_NAMES.map((mix): Ending => `${code} at ${mix}`)),
];

const SHAPE = '"delivered", "format rejected", "HMAC_FAIL at Mix A" or "REPLAY_DETECTED at Mix A", with the name of the mix.';

export const rules: ScenarioRules<Ending> = {
  exercise: 'how-does-it-end',
  noun: 'transmission',
  shape: SHAPE,
  read(item, place) {
    const found = ENDINGS.find((ending) => ending === item);
    if (!found) throw new Error(`Item ${place} of your list is not a possible ending: ${SHAPE}`);
    return found;
  },
  agrees: (prediction, answer) => prediction === answer,
  say: (prediction) => `"${prediction}"`,
  toWire: (value) => value,
};

/* ---------- On paper ---------- */

export const CARELESS = [
  'remembersForgedCopies', // a mix remembers a packet before it has checked the MAC
  'changedPayloadLooksNew', // the tag comes from the bytes of the packet
  'memoryIsCheckedFirst', // a changed copy of an old packet is called a replay
  'oneMemoryForAll', // the first mix knows what any other mix has accepted
  'neverForgets', // a restart changes nothing
  'mixesCheckThePayload', // a changed payload fails at the next mix
  'refusedLeavesNoTrace', // the mixes before the refusal forget the packet again
] as const;
export type CarelessRule = (typeof CARELESS)[number];

/** Follow the transmissions on paper. With `rule`, make one careless mistake. */
export function follow({ paths, transmissions }: Scenario, rule?: CarelessRule): Ending[] {
  let memory: readonly { readonly mix: MixName; readonly name: string }[] = [];
  return transmissions.map(({ packet, start, change, forget }): Ending => {
    if (rule !== 'neverForgets') memory = memory.filter((entry) => !forget.includes(entry.mix));
    const before = memory;
    const whole = paths[packet]!;
    let changedPayload = false;
    const refuse = (ending: Ending): Ending => {
      if (rule === 'refusedLeavesNoTrace') memory = before;
      return ending;
    };
    for (const mix of whole.slice(whole.indexOf(start))) {
      const touched = change?.before === mix ? change.part : null;
      if (touched === 'payload') {
        if (rule === 'mixesCheckThePayload') return refuse(`HMAC_FAIL at ${mix}`);
        changedPayload = true;
      }
      const broken = touched === 'beta' || touched === 'gamma';
      const name = changedPayload && rule === 'changedPayloadLooksNew' ? `${packet} changed` : packet;
      const known = rule === 'oneMemoryForAll'
        ? mix === start && before.some((entry) => entry.name === packet)
        : memory.some((entry) => entry.mix === mix && entry.name === name);
      if (known && (!broken || rule === 'memoryIsCheckedFirst')) return refuse(`REPLAY_DETECTED at ${mix}`);
      if (!broken || rule === 'remembersForgedCopies') memory = [...memory, { mix, name }];
      if (broken) return refuse(`HMAC_FAIL at ${mix}`);
    }
    return changedPayload ? 'format rejected' : 'delivered';
  });
}

export interface Reading {
  readonly right: readonly Ending[];
  readonly careless: Readonly<Record<CarelessRule, readonly Ending[]>>;
}

/** The right endings, and what each careless rule says. */
export function readScenario(scenario: Scenario): Reading {
  const careless = Object.fromEntries(CARELESS.map((rule) => [rule, follow(scenario, rule)])) as Record<CarelessRule, Ending[]>;
  return { right: follow(scenario), careless };
}

/* ---------- Drawing ---------- */

export const kindOf = (ending: Ending): Kind => ending.split(' at ')[0] as Kind;

/** Each kind of ending comes one to three times. Nothing can be a replay before anything was sent. */
export function allowed(kinds: readonly Kind[]): boolean {
  return kinds[0] !== 'REPLAY_DETECTED' && KINDS.every((kind) => {
    const count = kinds.filter((one) => one === kind).length;
    return count >= 1 && count <= 3;
  });
}

function randomTransmission(paths: Scenario['paths']): Transmission {
  const packet = pick(PACKETS);
  const path = paths[packet]!;
  const first = randomBelow(2) === 1 ? 0 : randomBelow(path.length);
  return {
    packet,
    start: path[first]!,
    change: randomBelow(5) < 3 ? { part: pick(PARTS), before: pick(path.slice(first)) } : null,
    forget: randomBelow(5) === 0 ? [pick(MIX_NAMES)] : [],
  };
}

function tryToDraw(): Scenario | null {
  const kinds = Array.from({ length: CASES }, () => pick(KINDS));
  if (!allowed(kinds)) return null;
  const paths = Object.fromEntries(PACKETS.map((packet) => [packet, shuffled(MIX_NAMES).slice(0, 2 + randomBelow(3))]));
  const transmissions: Transmission[] = [];
  for (const wanted of kinds) {
    let found: Transmission | undefined;
    for (let tries = 0; tries < 40 && !found; tries += 1) {
      const one = randomTransmission(paths);
      const endings = follow({ paths, transmissions: [...transmissions, one] });
      if (kindOf(endings[endings.length - 1]!) === wanted) found = one;
    }
    if (!found) return null; // for example a replay before any packet was accepted
    transmissions.push(found);
  }
  return { paths, transmissions };
}

const same = (a: readonly Ending[], b: readonly Ending[]): boolean => a.every((ending, place) => ending === b[place]);

/** Draw the kinds of the endings first, then transmissions that end so and prove every careless rule wrong. */
export function drawScenario(): Scenario {
  for (;;) {
    const scenario = tryToDraw();
    if (!scenario) continue;
    const { right, careless } = readScenario(scenario);
    if (CARELESS.every((rule) => !same(careless[rule], right))) return scenario;
  }
}

/* ---------- Running it ---------- */

const MESSAGE = 'one message for the exit';

/** The packet as the mix at this place of its path receives it, as the sender computed it. */
function copyFor({ build, payloads }: PacketBuild, place: number): SphinxPacket {
  return {
    header: { alpha: build.alphas[place]!, beta: build.betas[place]!, gamma: build.gammas[place]! },
    payload: payloads[place]!,
  };
}

/** Send everything through one network, in order. The mixes keep their memory between transmissions. */
export function runScenario({ paths, transmissions }: Scenario): Outcome<Ending>[] {
  const network = createNetwork();
  const known = directory(network);
  const mixNamed = (name: string) => network.mixes.find((mix) => mix.name === name)!;
  const packets = new Map(Object.entries(paths).map(([packet, path]) =>
    [packet, createPacket(pathOf(network, path), new TextEncoder().encode(MESSAGE), randomBytes(KAPPA))] as const));

  return transmissions.map(({ packet, start, change, forget }): Outcome<Ending> => {
    for (const name of forget) mixNamed(name).seen.clear();
    let mix = mixNamed(start);
    let moving = copyFor(packets.get(packet)!, paths[packet]!.indexOf(start));
    const accepted: string[] = [];
    for (;;) {
      if (change?.before === mix.name) {
        const length = change.part === 'payload' ? moving.payload.length : moving.header[change.part].length;
        moving = tamperedCopy(moving, change.part, randomBelow(length), 1 << randomBelow(8));
      }
      const result = processPacket(mix, moving, known);
      const here = mix.name as MixName;
      if (result.kind === 'drop') {
        const { code } = result;
        if (code !== 'HMAC_FAIL' && code !== 'REPLAY_DETECTED') throw new Error(`The lab reported ${code}, which cannot happen in this game. Run again.`);
        return {
          answer: `${code} at ${here}`,
          why: code === 'HMAC_FAIL'
            ? `${here} recomputed the MAC of the routing block and it did not match, so it dropped the packet and remembered nothing.`
            : `The MAC was right, but ${here} had already accepted a packet with the same shared secret, so it dropped this one.`,
          evidence: { accepted_by: accepted, code, at: here },
        };
      }
      accepted.push(here);
      if (result.kind === 'deliver') {
        const unpacked = unpadMessage(result.payload);
        const read = unpacked.intact && new TextDecoder().decode(unpacked.message!) === MESSAGE;
        return {
          answer: read ? 'delivered' : 'format rejected',
          why: read
            ? `Every mix on the way accepted it, and the exit ${here} read the message.`
            : `Every mix on the way accepted it, but at the exit ${here} the payload was noise, so the format check failed.`,
          evidence: { accepted_by: accepted, format_accepted: unpacked.intact },
        };
      }
      const next = result.nextHopId;
      mix = network.mixes.find((one) => equalBytes(one.id, next))!;
      moving = result.packet;
    }
  });
}

/** One fresh game for the browser Challenge. */
export function createHowDoesItEndGame(scenario: Scenario = drawScenario()): StudentGame<Ending[]> {
  return createScenarioGame(rules, {
    info: {
      paths: Object.fromEntries(Object.entries(scenario.paths).map(([packet, path]) => [packet, [...path]])),
      transmissions: scenario.transmissions.map((one) => ({ ...one, change: one.change && { ...one.change }, forget: [...one.forget] })),
    },
    names: scenario.transmissions.map((_, place) => `transmission ${place + 1}`),
    run: () => runScenario(scenario),
  });
}
