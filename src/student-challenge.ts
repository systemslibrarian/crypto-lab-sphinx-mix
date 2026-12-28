import starter from '../python/starters/how_does_it_end.py?raw';
import solution from '../python/solutions/how_does_it_end.py?raw';
import { mountScenarioPanel } from './challenge/panel';
import { createHowDoesItEndGame } from './challenge/how-does-it-end';

export function mountSphinxMixChallenge(panel: HTMLElement, reveal: () => void): void {
  mountScenarioPanel(panel, {
    lab: 'sphinx-mix',
    level: 'Advanced',
    goal: 'Predict how eight recorded packets end when an attacker sends them into the network again, and which mix refuses them.',
    intro:
      'In the exhibits above, one packet was sent twice, and one packet was changed. Here an attacker sends eight copies in a row, and what the mixes accepted before decides what happens next. Some copies are changed, some start in the middle of the path, and some mixes restart. You write the rule that follows each packet, and then the lab builds real packets and sends them through its own mixes.',
    rules:
      'Every game has 3 new paths and 8 new transmissions, and the lab makes new keys and packets for it. All four kinds of ending appear, and no kind comes more than three times. In our test of 3,000 games no list of answers came twice, so guessing almost never wins. You win a game when all 8 predictions are right. An exception, a wrong return type or a timeout stops the run as an error, and an error is never counted as a win.',
    exercise: {
      id: 'how-does-it-end',
      label: 'Where does each packet end?',
      description:
        'An attacker recorded three packets on every link of their paths. Then all mixes restarted, so their memories are empty. Now the attacker sends eight copies, one after the other. Your program gets the paths and the eight transmissions. It must say how each transmission ends and, if a mix refuses the packet, which mix it is.',
      inputHint:
        'Return a list of 8 texts, in the order of "transmissions": "delivered", "format rejected", "HMAC_FAIL at Mix A" or "REPLAY_DETECTED at Mix A", with the name of the right mix.',
      apiHint:
        'def predict(scenario) -> list[str]. Call scenario.info() with nothing between the parentheses. It returns a dictionary with "paths" and "transmissions". "paths" gives the mixes of each packet in order, and the last one is the exit. Each transmission is a dictionary with "packet", with "start", the mix that gets the copy first, with "change", and with "forget", a list of mixes that restart just before this transmission. "change" is None, or a dictionary with "part" ("beta", "gamma" or "payload") and "before", the mix in front of which one bit of this part is changed.',
      explanation:
        'The success rate is the percentage of fresh games for which all your predictions were right. The result is about what the mixes of this lab refuse. It does not say whether an observer can link a sender to a receiver, because that also depends on the traffic, as exhibit 6 shows.',
      card: {
        construction:
          'Each mix shares one secret with the sender for each packet. It uses this secret to check the MAC (gamma) of the routing block (beta). Then it looks for a tag, made from the same secret, in its memory. Then it removes one layer and sends the packet to the next mix. No mix checks the payload. The exit removes the last layer and checks the format of the message.',
        game: '"start" is the first mix that gets the copy. The attacker uses the copy that was recorded just before this mix, and from there the packet follows the rest of its path. If there is a "change", one random bit of beta, gamma or the payload is changed just before the packet reaches the mix named in "before". A mix that restarts forgets all packets. The three packets have different secrets, so they never disturb each other.',
        budget: 'Reading the scenario is free, and you may do it up to 8 times. You get one list of answers per game.',
        predict:
          'An attacker changes one bit in the routing block of a packet and sends this copy to Mix A. The real packet arrives at Mix A one second later. Before you run anything, decide what happens to each of the two, and what Mix A has to do in the right order.',
        notes: [
          'Every mix has a memory of its own and does not know what other mixes have accepted.',
          'A mix that restarts forgets everything.',
          'In this lab a mix checks the MAC first and the memory second. Another program may look into its memory first, and would then give another code for some of these copies.',
          'Every game has all four kinds of ending, and no kind comes more than three times.',
        ],
        links: [
          { href: 'https://doi.org/10.1109/sp.2009.15', label: 'Sphinx: a compact and provably secure mix format' },
        ],
      },
      starter,
      solution,
      solutionTitle: 'Follow the packet, and keep one memory for each mix',
      prediction: 'Every fresh game is won: 100% success.',
      solutionExplanation:
        'The program keeps a list of accepted packets for every mix, and it empties the list when the mix restarts. It follows each packet from its first mix. If the routing block or its MAC was changed, the mix refuses the packet and remembers nothing, so the real packet can still arrive later. If the mix has accepted the packet before, it is a replay. This is also true when the payload was changed, because the tag comes from the shared secret and not from the bytes. Otherwise the mix remembers the packet and sends it on. The mixes before a refusal have already accepted the packet, so they will refuse it next time. A program that remembers forged copies is wrong in every game here.',
      createGame: () => createHowDoesItEndGame(),
    },
    returnShape:
      'In this lab, <code>predict(scenario)</code> returns a list of 8 texts, for example <code>return ["delivered", "REPLAY_DETECTED at Mix A", "format rejected", "HMAC_FAIL at Mix C", "delivered", "HMAC_FAIL at Mix B", "REPLAY_DETECTED at Mix D", "format rejected"]</code>.',
    classroom: {
      steps: [
        'Run the starter without changing it. Take one game and draw the paths of P1, P2 and P3.',
        'Make a table with one column for each mix. After every transmission, write down which packets each mix now remembers.',
        'Finish the program and compare your measured success with your prediction.',
        'Change the solution so that a mix remembers a packet before it checks the MAC. Find a game that it loses, and explain what an attacker could do to such a network.',
        'A mix cannot remember tags forever. Say what an attacker can do on the day when a mix deletes its old tags, and how new keys for the mix would help.',
      ],
      handIn: 'Hand in your program, your table, the exported results and your answers to the last two steps.',
    },
  }, reveal);
}
