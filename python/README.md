# Sphinx Mix Python kit

This kit plays the same game as the
[Challenge on the page](https://systemslibrarian.github.io/crypto-lab-sphinx-mix/#challenge),
on your own computer. You need Python 3.10 or newer. There is nothing to install.

## Start here

1. Open `starters/how_does_it_end.py` and read it. It prints the eight transmissions.
2. Run it. It says that every packet arrives, so it wins no games yet.

   ```sh
   python3 run_game.py starters/how_does_it_end.py
   ```

3. Follow every packet from mix to mix, and decide where it ends.

On Windows, type `py` instead of `python3`.

## The exercise

An attacker recorded three packets, P1, P2 and P3, on every link of their paths. Then all mixes restarted,
so their memories are empty. Now the attacker sends eight copies into the network, one after the other, and
some of them are changed. How does each transmission end?

`scenario.info()` returns a dictionary:

| Name | Value |
| --- | --- |
| `paths` | for each packet, the list of its mixes in order. The last one is the exit. |
| `transmissions` | the list of the eight transmissions, in order |

Each transmission is a dictionary:

| Name | Value |
| --- | --- |
| `packet` | `"P1"`, `"P2"` or `"P3"` |
| `start` | the mix that gets the copy first. The attacker uses the copy that was recorded just before this mix. From there the packet follows the rest of its path. |
| `change` | `None`, or a dictionary with `part` and `before`: one bit of this part is changed just before the packet reaches the mix `before` |
| `forget` | mixes that restart just before this transmission. A mix that restarts forgets all packets. |

The parts that can be changed are the parts of the packet on the page: `"beta"` is the routing block,
`"gamma"` is its MAC, and `"payload"` is the encrypted message.

The rules are the rules of the page:

- A mix first checks the MAC of the routing block, and then it looks into its memory. Each mix has a memory
  of its own.
- The memory holds a tag that comes from the secret that the mix shares with the sender. All copies of one
  packet give the same tag at the same mix. Two different packets never do.
- No mix checks the payload. The exit checks its format after the last layer is removed.

`predict(scenario)` must return a list of eight texts, one for each transmission:

| Ending | Meaning |
| --- | --- |
| `"delivered"` | the exit reads the message |
| `"format rejected"` | the packet reaches the exit, but the payload is noise |
| `"HMAC_FAIL at Mix A"` | Mix A refuses the packet because the MAC does not match. Use the name of the right mix. |
| `"REPLAY_DETECTED at Mix A"` | Mix A refuses the packet because it has accepted it before. Use the name of the right mix. |

You win a game when all eight texts are right. Every game has all four kinds of ending, and no kind comes more
than three times. You may call `scenario.info()` up to 8 times per game.

`run_game.py` prints what happened in each game, then your success rate with a 95% interval.
Add `--trials 20` to play more games.

As on the page, your program runs in its own Python process and gets only the methods of the scenario. The
keys stay in the other process, and the packets are sent only after your answer is in. Your program may use
4 seconds for each game. An error, a broken rule or more time than that ends the whole run, and the stopped
game is not a win and not a loss.

## Differences from the page

The packet format is the same: a chain of blinded group elements, a routing block of 176 bytes with a filler,
a MAC of 16 bytes for each mix, and a payload of 1024 bytes under one wide-block cipher. The building blocks
are different, because Python has no ristretto255 and no ChaCha20:

- The group is a group of numbers modulo a prime of 1024 bits (RFC 2409, group 2). Real systems no longer use
  this size.
- The keystream comes from SHAKE-256.

So the packets are really built, changed and peeled, and the right answers are the same. The bytes are not.
This kit cannot read a packet of the page.

## What is in the kit

- `starters/`: the program for you to finish.
- `solutions/`: a worked answer. Try it yourself first.
- `oracle.py`: the packets, the mixes and the transmissions.
- `run_game.py`: plays the games and counts the wins.
- `labkit/`: the frame of the game, the separate process and small helper functions. You do not need to
  read it.
- `tests/` and `fixtures/`: checks for the kit itself. Run them with
  `python3 -m unittest discover -s tests`.

This is a teaching program and nobody has audited it. Do not use it to protect real messages. Real systems
should use a maintained and reviewed library.
