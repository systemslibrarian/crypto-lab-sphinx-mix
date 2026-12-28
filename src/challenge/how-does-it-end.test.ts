import { describe, expect, it } from 'vitest';

import fixture from '../../python/fixtures/transmissions.json';
import { allowed, CARELESS, createHowDoesItEndGame, drawScenario, kindOf, readScenario, runScenario, type Ending, type Scenario } from './how-does-it-end';

/** Transmissions with endings worked out by hand. The Python kit reproduces the same file. */
const byHand = fixture.scenarios.map(({ why, paths, transmissions, answers }) => ({
  why,
  scenario: { paths, transmissions } as unknown as Scenario,
  answers: answers as Ending[],
}));

/** A student's program, written again here from the rules of the game: one set of packets for each mix. */
const judge = ({ paths, transmissions }: Scenario, remembersForgedCopies = false): Ending[] => {
  const seen = new Map<string, Set<string>>();
  const memoryOf = (mix: string): Set<string> => seen.get(mix) ?? seen.set(mix, new Set()).get(mix)!;
  return transmissions.map(({ packet, start, change, forget }) => {
    for (const mix of forget) memoryOf(mix).clear();
    const path = paths[packet]!;
    for (let place = path.indexOf(start); place < path.length; place += 1) {
      const mix = path[place]!;
      if (change !== null && change.before === mix && change.part !== 'payload') {
        if (remembersForgedCopies) memoryOf(mix).add(packet);
        return `HMAC_FAIL at ${mix}` as const;
      }
      if (memoryOf(mix).has(packet)) return `REPLAY_DETECTED at ${mix}` as const;
      memoryOf(mix).add(packet);
    }
    return change?.part === 'payload' ? 'format rejected' : 'delivered';
  });
};

describe('How does each transmission end Challenge', () => {
  it('reproduces every transmission that was worked out by hand, with real packets and mixes', () => {
    expect(byHand).toHaveLength(5);
    for (const { why, scenario, answers } of byHand) {
      expect(runScenario(scenario).map((one) => one.answer), why).toEqual(answers);
      expect(readScenario(scenario).right, why).toEqual(answers);
      expect(judge(scenario), why).toEqual(answers);
    }
  });

  it('gives the program the paths and the transmissions, and nothing about the outcome', async () => {
    const scenario = drawScenario();
    expect(await createHowDoesItEndGame(scenario).oracles.info!(null)).toEqual({ paths: scenario.paths, transmissions: scenario.transmissions });
  });

  it('is won in fresh games by following the mixes, and never when a forged copy is remembered', async () => {
    for (let trial = 0; trial < 10; trial += 1) {
      const scenario = drawScenario();
      const game = createHowDoesItEndGame(scenario);
      expect(await game.finish(game.parseResult(judge(scenario)))).toMatchObject({ won: true, title: 'All 8 predictions are right' });
      const careless = createHowDoesItEndGame(scenario);
      const lost = await careless.finish(careless.parseResult(judge(scenario, true)));
      expect(lost.won).toBe(false);
      expect(lost.detail).toMatch(/^Your program predicted "REPLAY_DETECTED at (Mix [A-E])"\. /);
    }
  });

  it('draws only allowed games, and all seven careless rules fail every time', () => {
    const lists = new Set<string>();
    for (let draw = 0; draw < 300; draw += 1) {
      const scenario = drawScenario();
      const { right, careless } = readScenario(scenario);
      expect(judge(scenario)).toEqual(right);
      expect(scenario.transmissions).toHaveLength(8);
      expect(allowed(right.map(kindOf))).toBe(true);
      expect(CARELESS).toHaveLength(7);
      for (const rule of CARELESS) expect(careless[rule], rule).not.toEqual(right);
      lists.add(right.join());
    }
    expect(lists.size).toBeGreaterThan(297);
  });

  it('says which mix refused a packet, or what the exit found', () => {
    const paths = { P1: ['Mix A', 'Mix B'], P2: ['Mix C', 'Mix D'], P3: ['Mix D', 'Mix E'] } as const;
    const send = (part: 'beta' | 'gamma' | 'payload' | null, before: 'Mix A' | 'Mix B' = 'Mix B') =>
      ({ packet: 'P1', start: 'Mix A', change: part && { part, before }, forget: [] }) as const;
    const whys = runScenario({ paths, transmissions: [send('gamma', 'Mix A'), send(null), send(null)] }).map((one) => one.why);
    expect(whys).toEqual([
      'Mix A recomputed the MAC of the routing block and it did not match, so it dropped the packet and remembered nothing.',
      'Every mix on the way accepted it, and the exit Mix B read the message.',
      'The MAC was right, but Mix A had already accepted a packet with the same shared secret, so it dropped this one.',
    ]);
    expect(runScenario({ paths, transmissions: [send('payload')] })[0]!.why).toBe(
      'Every mix on the way accepted it, but at the exit Mix B the payload was noise, so the format check failed.',
    );
  });
});
