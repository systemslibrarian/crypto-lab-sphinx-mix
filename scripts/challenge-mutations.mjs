/**
 * One deliberate mistake per entry, in the code that decides who wins the Challenge.
 * check-challenge-mutations.mjs applies them one at a time and requires the named test to fail.
 */
export const sourceFile = 'src/challenge/how-does-it-end.ts';
export const testFile = 'src/challenge';

const frame = 'src/challenge/scenario-game.ts';
const byHand = "reproduces every transmission that was worked out by hand, with real packets and mixes";

export const mutations = [
  // The win and lose check.
  { name: 'a game with a wrong prediction is won', owner: 'is won only when every prediction is right', file: frame,
    before: 'won: right === cases.length',
    after: 'won: right >= cases.length - 1' },
  { name: 'a wrong prediction counts as right', owner: "is won in fresh games by following the mixes, and never when a forged copy is remembered",
    before: "prediction === answer,",
    after: "prediction !== answer," },
  // The lab's own outcome.
  { name: "a restart forgets nothing", owner: byHand,
    before: "for (const name of forget) mixNamed(name).seen.clear();",
    after: "for (const name of forget) mixNamed(name);" },
  { name: "every copy is the one that the sender sent", owner: byHand,
    before: "copyFor(packets.get(packet)!, paths[packet]!.indexOf(start))",
    after: "copyFor(packets.get(packet)!, 0)" },
  { name: "the exit does not read the message", owner: byHand,
    before: "const read = unpacked.intact && new TextDecoder().decode(unpacked.message!) === MESSAGE;",
    after: "const read = unpacked !== undefined;" },
];
