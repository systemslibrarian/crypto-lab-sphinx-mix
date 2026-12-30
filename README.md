# Sphinx Mix

**Mix-network packet format · Danezis & Goldberg, IEEE S&P 2009**

Peel a real Sphinx packet across three mixes — per-hop ristretto255 blinding, a header
that never changes length, a LIONESS-protected payload — then watch one sender on a quiet
network leave zero uncertainty about the sender while every performed packet check passes.

---

## What It Is

A browser demo of the **Sphinx mix-network packet format**, built to teach one distinction
that most explanations of anonymity systems blur:

> **Packet diffusion changes the bytes. A computational unlinkability guarantee limits an
> observer’s ability to link packets under a specified model. Traffic anonymity also
> depends on the network and its traffic.**

**The primitives, exactly.**

| Role | Primitive | Specification |
|---|---|---|
| Group, per-hop blinding chain | **ristretto255** | RFC 9496 (December 2023) |
| Header MAC `μ` | **HMAC-SHA-256**, truncated to κ = 16 bytes | RFC 2104; RFC 4231 test vectors; FIPS 180-4 |
| Routing-block PRG `ρ`, filler | **ChaCha20** keystream | RFC 8439 (June 2018) |
| Payload PRP `π` | **LIONESS**, from ChaCha20 + HMAC-SHA-256 | Anderson & Biham, *Two Practical and Provably Secure Block Ciphers: BEAR and LION*, FSE 1996 |
| Blinding-factor derivation `h_b` | **SHA-512**, reduced mod ℓ | FIPS 180-4 |
| Packet format | **Sphinx** | Danezis & Goldberg, IEEE S&P 2009; [ePrint 2008/475](https://eprint.iacr.org/2008/475) |

The Sphinx paper describes a construction and provides a security proof. This lab uses a
teaching profile with primitive reference vectors and ordinary packet round trips.
[Nym](https://nym.com/docs/network/mixnet-mode/traffic-flow) and
[Katzenpost](https://katzenpost.network/docs/specs/sphinx/) use their own Sphinx-based
formats. [Loopix §4.1.1](https://www.usenix.org/system/files/conference/usenixsecurity17/sec17-piotrowska.pdf#page=9)
describes a variant with auxiliary routing information.

The lab uses a 32-byte (256-bit) key for IETF ChaCha20. The original ChaCha design also
specified 16-byte keys. See [RFC 8439 §2.3](https://www.rfc-editor.org/rfc/rfc8439.html#section-2.3).

**Why ristretto255, and why not X25519.** Sphinx does not perform one Diffie–Hellman; it
performs a chain, built by re-blinding the same group element at each hop:

```
alpha_0 = g^x            s_0 = y_0^x            b_0 = h_b(alpha_0, s_0)
alpha_1 = alpha_0^{b_0}  s_1 = y_1^{x b_0}      b_1 = h_b(alpha_1, s_1)
alpha_2 = alpha_1^{b_1}  s_2 = y_2^{x b_0 b_1}
```

Each mix recomputes its own `s_i = alpha_i^{x_i}`; the sender predicts all of them from `x`
alone. That only works if exponents compose as plain integers modulo the group order.
[RFC 7748 §5](https://www.rfc-editor.org/rfc/rfc7748.html#section-5) defines X25519 to clamp
each 32-byte scalar input. Two successive calls still perform group multiplication
with the product of their decoded scalars. Feeding an encoded product into a single
X25519 call applies the decoder again and generally changes the scalar, so the
clamped API cannot substitute for the unrestricted scalar multiplication used by
the sender to predict the routing secrets. [RFC 9496 §§3 and 4](https://www.rfc-editor.org/rfc/rfc9496.html#section-3)
exposes ristretto255 as a prime-order group with canonical encodings, abstracting
over Curve25519's cofactor of 8. The in-page **parameters** disclosure describes
the same boundary.

**Why LIONESS and not a stream cipher over the payload.** Under a stream cipher a payload is
malleable bit for bit: flip bit 37 of the ciphertext and bit 37 of the plaintext flips,
everything else survives. An adversary controlling the first and last hop can therefore *tag*
a packet — mark it on the way in, recognise the mark on the way out, link the two
observations. LIONESS is an **unbalanced four-round Feistel network** whose rounds alternate
a stream cipher keyed by the narrow left half with a keyed hash of the wide right half:

```
R ^= S(L ^ k1)      L ^= H(k2, R)      R ^= S(L ^ k3)      L ^= H(k4, R)
```

The wide-block permutation typically spreads a change across the payload. The header MAC
covers only the routing block, so an altered payload can still reach the exit and fail its
format check. Diffusion measurements describe these sample changes. A tagging-resistance
guarantee depends on the packet construction and adversary model.

**Parameters.** κ = 16 bytes, r = 5 (maximum path length), routing block β = (2r+1)·κ = 176
bytes, header = 224 bytes, payload = 1024 bytes, whole packet = 1248 bytes — for *every*
path length from one hop to five. The Fixed Length panel builds a sample for the chosen path and reports its header, payload and serialized packet lengths.

**Honest scoping.** **Not production crypto — a teaching demo.**

* **Real:** the ristretto255 group operations, the per-hop blinding chain, the HMAC-SHA-256
  header MACs, the ChaCha20 filler and routing-block keystream, the LIONESS permutation,
  every failure check, and every packet built or peeled anywhere on the page. Everything runs
  in the browser; no key material leaves the tab and there is no backend to send it to.
* **Simulated:** the traffic, relay scheduling, and observer. Exhibit 6 queues all packets in a single batch before the first round. Mixes process
  the queues and release pools in integer rounds, which can include a final idle round. It runs the teaching format’s packet
  processing and checks. The timing and sender uncertainty come from the configured model.
* **Not present:** constant-time execution (JavaScript offers no timing guarantees at all),
  a directory authority, key rotation, epoch handling, packet-size negotiation, or any
  persistence — mix keys are regenerated on every page load.

**What this does NOT prove.** The Hamming/histogram checks are diffusion and format regressions, not proofs of computational unlinkability. A public half-bit XOR mask passes such diagnostics while remaining perfectly linkable. The [PoPETs 2024 Sphinx analysis](https://petsymposium.org/popets/2024/popets-2024-0140.php) proves an adapted construction under GDH with explicit service/integrated and reply-path models. This forward-only lab does not automatically inherit that theorem or reproduce the reply/nymserver attack. **A packet format alone does not provide anonymity.**
That comes from mixing and from traffic conditions the packet format cannot supply. The
evidence is exhibit 6's first preset — one sender, immediate forwarding, every check green,
anonymity-set entropy exactly 0 bits — and it is asserted as a test, not merely stated:
`e2e/claims.spec.ts`.

---

## Exhibits

1. **Build a path** — Build a packet for a message, then inspect its calculated layers in construction
   order, innermost first. Each step shows one hop’s routing block, MAC, filler
   and the fixed lengths.
2. **Peel** — Step a packet through three mixes one hop at a time. Each hop derives its
   shared secret, checks the header MAC, unwraps the routing block, blinds the group element
   and forwards. Peel looks up replay tags in the relay’s cache without storing them.
   The exit compares the recovered identifier and message bytes with the sample
   values shown before the first hop. The routing instruction END identifies the exit.
   The separate payload checks enforce the fixed size, zero prefix, and declared message
   length. The measurement panel shows both complete routing blocks and compares them with a
   **Hamming distance**
   and a **byte-distribution histogram**, with the coincidentally-matching bytes highlighted —
   not as "zero shared bytes", which is false and which a disclosure explains at length.
3. **Fixed length** — Drive the path from one hop to five. The header, the payload and the
   whole packet keep their respective byte counts at every setting. A proportional bar compares
   instructions plus padding with filler in the innermost routing block. The filler
   grows by exactly as much as the zero padding shrinks. The exit’s END marker and
   delivery identifier keep their sizes. Each forwarder appends 2κ keystream bytes and masks
   any earlier filler with its own stream. The sender precomputes the combined tail, following
   Danezis and Goldberg §3.2 and Figures 1–2.
4. **Replay** — Send a packet, watch it arrive; send the same bytes again and watch the first
   mix refuse them with `REPLAY_DETECTED`. A control clears every mix's memory so you can see
   what a stateless mix would allow. The disclosure explains why the tag is over the shared
   secret rather than over the packet bytes.
5. **Tagging** — Flip one byte of the header and one byte of the payload, side by side.
   The header flip in the sample triggers `HMAC_FAIL` at the next hop. The route can
   forward the payload change because header MACs cover the routing block. The exit
   reports whether the decoded payload fits the expected format. A passing format
   check alone does not establish intact or authentic message bytes.
6. **Timing correlation** — Run the whole mixnet. Start with one sender and immediate
   forwarding: every performed check passes and the reported sender entropy is zero.
   That identifies the sender in the model. It leaves open which of that sender’s inputs
   matches each output. Change the sender count, cover packets per real message and pool threshold. Compare delivered and held
   packets before comparing entropy, which is bounded by log₂(senders) for each delivery.
   The table labels true senders using simulator data and summarizes the modeled observer’s uncertainty.
   Each timing run keeps its own replay caches, separate from the Replay exercise.

7. **Path length leak** — What the last mix can count. In the original design the unused tail
   of the innermost routing block is zero padding; the exit decrypts its block, counts the run
   of zeros after the identifier, and has the path length (Kuhn, Beck and Strufe, "Breaking and
   (Partially) Fixing Provably Secure Onion Routing", arXiv:1910.13772, §IV-A: "The exit node
   hence can learn the length of the chosen path"). Build a real packet at any length from one
   to five, read the run off the decrypted block, then switch the padding to random bytes — the
   paper's fix — and watch the run disappear while delivery stays exactly as it was. A trial
   builds 100 packets per mode, with equal numbers at each of the five path lengths. It reports
   the observed correct readings or guesses, separately from successful deliveries. When the
   padding check gives no reading, the exercise guesses uniformly. With no other evidence, the
   guessing benchmark is 1 in 5. The observed score alone cannot establish path-length privacy.
   A second card runs the same paper's payload attack: one marked packet
   among three, every MAC green, exactly one failed integrity check at the far end.

8. **Challenge** — Write a Python program that predicts how eight recorded packets end when an
   attacker sends them again.

Plus, on the page itself: a plain-language "what is a mix network" intro, a break-it-yourself
learner check, the five failure codes with their explanations, and the parameters the lab runs
at.

---

## Challenge: How Does Each Transmission End?

The [Challenge panel](https://systemslibrarian.github.io/crypto-lab-sphinx-mix/#challenge) lets students write and run Python in the page. It has one exercise, at advanced level.

| The program receives | It must return |
| --- | --- |
| the paths of three recorded packets, and eight transmissions, each with the mix that gets the copy first, the part that is changed on the way and the mixes that restart | a list of eight endings: `"delivered"`, `"format rejected"`, `"HMAC_FAIL at Mix A"` or `"REPLAY_DETECTED at Mix A"`, with the name of the mix |

A game is won only when all answers agree with the lab. The lab computes no outcome before it has the answers. It then makes five mixes with fresh keys, builds real packets and sends everything through the mixes, one transmission after the other.

| Program | Predicted wins | Why |
| --- | --- | --- |
| The worked solution | every game | It keeps one memory for each mix and follows every packet from mix to mix. |
| The starter, which answers `"delivered"` for everything | none | In every game all four kinds of ending appear. |
| A program in which a mix remembers a forged copy | none | In every game a packet with a good MAC follows a forged copy of it at the same mix. |
| The best guess without the facts | almost none | In a test of 3,000 games no list of answers came twice. |

The page counts wins over 10 to 20 fresh games and shows the success rate with a 95% interval. An exception, a wrong return type or a timeout stops the run as an error and is never counted as a win. The game never touches the packets and mixes of the acts above.

The rules of the game are in `src/challenge/how-does-it-end.ts`. Python runs in the browser with Pyodide, which is served from this site and is loaded only after the first run.

**Python kit.** The panel links to `sphinx-mix-python-kit.zip`, which plays the same game on your own computer. It needs Python 3.10 or newer and nothing else. Its source is in [`python/`](python/), with its own [README](python/README.md).

---

## When to Use It

**Use this exhibit to study** a fixed-size routing header, per-hop shared secrets, and replay
checks. In a mix network, the packet format is one part of the design. Traffic anonymity also
depends on the traffic model, the mixing strategy, and the adversary’s observations.

**Do NOT use it when:**

* **You need a latency or anonymity estimate for a deployed system.** In Exhibit 6, a single
  sender with immediate forwarding gives the simulated timing observer one possible sender
  per delivery. A deployed system's latency and anonymity depend on its scheduling, traffic,
  and observer model. For example, [Loopix](https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/piotrowska)
  combines brief independent message delays with cover traffic.
* **There is only one plausible sender.** A mix format cannot manufacture an anonymity set.
  Every modeled delivery then has the same known sender, regardless of packet checks.
* **You need end-to-end authenticity from the format.** Sphinx deliberately does not provide
  it — see *What Can Go Wrong*.
* **You want to build it from `X25519`.** The sender needs multiplication by an arbitrary
  product of blinding scalars. An X25519 call clamps the encoded scalar input.
* **You want to copy this code.** This is a teaching implementation: not constant-time, no
  key rotation, no directory, no epochs.

---

## Live Demo

**<https://systemslibrarian.github.io/crypto-lab-sphinx-mix/>**

Everything runs client-side. Build accepts up to 1,006 UTF-8 bytes and keeps oversized input in the editor so you can shorten it. Build a path lets you inspect the layers of the packet for your message. Peel creates a separate
three-hop sample and displays the shared secret each mix derives as that sample moves through the
route. In Fixed Length, vary the path from one to five hops and watch the header stay the same size.
Other panels let you replay a packet into a `REPLAY_DETECTED`, flip
individual bytes of the header and the payload and compare what happens, run a mixnet
under six different traffic configurations while an entropy meter reports what a passive
observer learns, and let the last mix count the zero padding to read off the path length —
then swap the padding for random bytes and watch it lose the count.

---

## What Can Go Wrong

The threat model, and the places this construction has historically been got wrong.

**The adversary exhibit 6 models.** A global passive observer: it sees every packet on every
link with a timestamp, including the sender-to-first-mix and last-mix-onward links, and it
knows each mix's flushing rule. The model gives the observer no mix private keys and assumes
packet contents supply no links. The calculation averages sender probabilities at each flush.
It reports per-delivery sender uncertainty under that model and leaves open individual
packet matches from the full set of observations.

**Payload tagging is a subtle correlation channel with a long history in mix design.** It is
the reason the payload gets a wide-block permutation rather than a stream cipher, and it is
the specific mistake this lab was nearly built with. A stream-cipher payload lets an adversary
who controls the entry and exit points flip a chosen bit on the way in and look for the
corresponding flip on the way out: a low-noise, targeted link between two observations, costing
one bit. Because the mixes do not authenticate the payload, nothing on the path stops it. The
answer is not to add a MAC — a MAC the mixes could check would have to be re-computable at every
hop, which hands the mixes a linking oracle of their own — but to make the mark unrecognisable.
LIONESS does that. Exhibit 5 lets you perform the attack and watch the flipped bit fail to
survive as a recognisable bit.

**That is not the same as producing no signal at all.** Kuhn, Beck and Strufe
(arXiv:1910.13772, §V-A) point out that the destroyed payload is itself the mark: no mix checks
the payload, so the packet still arrives, and it is the one arrival whose integrity check
fails. In Sphinx as designed the recipient's address is inside the payload the attack destroys,
so "the sender can only be linked to the exit node"; where the recipient is the last relay, as
in HORNET's setup phase, a corrupt recipient "just has to notice that Sphinx's integrity check
at the receiver failed". Exhibit 7 runs it: three senders, one marked packet, one failed check.

**The last mix learns the path length in the original design.** The fixed-size header has
the same byte count at every supported path length. Traffic observations such as timing fall
outside that format property. The exit decrypts the innermost block and sees its zero padding: the run is (2(r − ν) + 1)·κ bytes long, so counting it gives ν. This lab builds the
original design by default, because that is the paper it implements, and an earlier version of
exhibit 3 said the last mix "has no way to tell" padding from filler — which the lab's own
header code contradicted. Exhibit 7 shows the leak and the fix (random padding, same paper);
`src/sphinx/pathleak.test.ts` asserts the exit recovers every ν under zero padding, does no
better than chance under random padding, and that delivery is unaffected.

**Anti-tagging is not integrity, and this lab says which one it chose.** LIONESS is a PRP, not
an authentication code. It converts targeted modification into unpredictable corruption; it
hands nobody an authenticity verdict. This lab uses the paper's route to a corruption check —
**recognisable payload structure**. The exit checks the fixed length, a 16-byte zero prefix
and whether the declared message length fits. For a uniformly random decoded payload,
the probability of passing the prefix check alone is 2⁻¹²⁸. Passing that check and the
length check establishes only the expected structure. An end-to-end authenticator using a key
unavailable to the mixes can provide a separate authenticity check at the application layer.

**Check ordering is load-bearing.** A mix verifies the header MAC *before* recording the replay
tag. Reversed, an adversary could take a legitimate packet in flight, corrupt one byte of the
routing block and race it to the mix; the forged packet would poison the seen-set and the real
packet would be dropped behind it as a replay. That is a one-byte denial of service against any
packet an adversary can see. `src/sphinx/failures.test.ts` has a test named for exactly that.

**The replay set grows without bound.** A mix that remembers every tag forever eventually
cannot. A mix that expires tags re-opens the replay window for anything older than the cutoff.
Production designs bound it with an epoch: mix keys rotate, and tags older than the current
epoch are discarded along with the key that could have derived them. This lab does not implement
epochs, and says so in-page.

**A threshold mix does not flush a partial pool.** Raise the threshold above the traffic and
real packets sit in pools indefinitely. Exhibit 6 reports the stranded count. It calculates sender entropy only for packets that
were delivered. The effective size 2^H describes a uniform distribution with the same
entropy as the modeled sender distribution, and can differ from the number of possible senders.

**What exhibit 6's entropy figure does not model,** stated because pretending otherwise would be
the exact dishonesty this lab is about: long-term intersection and statistical disclosure attacks
across many rounds; active attacks such as n−1 flooding, where an adversary fills a pool with its
own packets so the one real packet is the only unknown; fingerprinting outside the mixnet; and any
adversary able to inject or delay. The results depend on the model's observation and scheduling
assumptions. Cover traffic can change which pools fill and which sender distributions are mixed.
This exhibit reports the delivered sample and its entropy. Long-term effects need a separate model.

**Diffusion is not unlinkability.** Coincidentally matching bytes are normal, and Hamming distance and marginal histograms help catch gross regressions. They do not measure adversarial linking advantage. A fixed public XOR mask can produce half-bit changes and uniform marginals while being perfectly invertible; the regression suite includes this counterexample. Computational unlinkability needs a construction-specific model and proof, not a histogram threshold.

---

## Real-World Usage

Sphinx is not a historical curiosity; it is the packet format currently in production use for
mixnets.

* **Nym** — the Nym mixnet uses a Sphinx-derived packet format over a Loopix-style stratified
  topology with Poisson mixing and cover traffic.
* **Katzenpost** — a mixnet framework whose wire format is Sphinx, with an explicit
  specification of the instantiation (group, KDFs, payload PRP) that the paper leaves open.
* **Loopix** (Piotrowska, Hayes, Elahi, Meiser, Danezis, USENIX Security 2017) — the design that
  pairs Sphinx packets with Poisson mixing and loop cover traffic, and the source of the
  argument that the packet format alone is not the anonymity story.
* **Lightning Network onion routing** — BOLT #4 specifies a Sphinx-derived format for HTLC
  routing. The routing-information field is 1,300 bytes. The complete v0 HTLC onion is
  1,366 bytes: one version byte, a 33-byte public key, the routing-information field, and a
  32-byte HMAC. This lab’s header MAC is 16 bytes. See [BOLT #4, Packet Structure](https://github.com/lightning/bolts/blob/master/04-onion-routing.md#packet-structure).

LIONESS itself shows up wherever a wide-block PRP is needed on a budget: Sphinx payloads, and
historically in disk-encryption proposals where a sector must behave as a single block.

---

## How to Run Locally

```bash
npm install
npm run dev          # http://localhost:5173/crypto-lab-sphinx-mix/

npm test             # unit, failure-path and spec-KAT suites (Vitest)
npm run build        # typechecks src/ and e2e/, then builds

npx playwright install chromium   # NOT --with-deps
npm run test:a11y    # axe WCAG 2.1 A/AA gate against the production build
npm run test:claims  # the page-tells-the-truth suite
```

`npm run test:a11y` and `npm run test:claims` both build first and serve the result on port
4203, so what they judge is what ships.

---

## Build & Verify

**96 unit tests, all passing**, plus **claims tests**, **accessibility tests** and the tests of the
Challenge driving the production build in Chromium.

| Suite | File | Covers |
|---|---|---|
| Spec KATs | `src/sphinx/kat/kat.test.ts` (12 tests) | RFC 9496 App. A.1 — all 16 ristretto255 base-point multiples; RFC 9496 App. A.2 — 6 encodings a conforming decoder must reject; RFC 8439 App. A.1 blocks 0 and 1 and §2.4.2 encryption; RFC 4231 — all 7 HMAC-SHA-256 cases including the 128-bit truncation this lab's `γ` uses; FIPS 180-4 SHA-256/512 |
| End-to-end | `src/sphinx/roundtrip.test.ts` | round-trip at every path length 1–5; the header identical in size at all of them; the identifier reaching only the exit; every mix deriving the secret the sender predicted; empty and maximum-length messages |
| Failure paths | `src/sphinx/failures.test.ts` | all five failure codes reached through the real path, plus the MAC-before-replay ordering that stops a one-byte denial of service |
| Diffusion/format diagnostics (not an unlinkability proof) | `src/sphinx/unlinkability.test.ts` | Hamming distance within 6σ of `8n/2` for header, group element and payload; a χ² test on the output byte distribution; coincidental byte matches asserted as *expected*, not as a defect |
| LIONESS | `src/sphinx/lioness.test.ts` | permutation in both directions; wide-block diffusion across the 1024-byte block in the sampled cases, at five positions; the stream-cipher contrast measured at exactly one bit |
| Tagging | `src/sphinx/tagging.test.ts` | header flip caught at the next hop; payload flip caught by nobody and arriving destroyed; `γ` recomputed identically after a payload flip, which is the asymmetry made measurable |
| Traffic | `src/sphinx/traffic.test.ts` | the entropy arithmetic; NEG-1 as an executable fixture; the log₂(senders) ceiling; a larger pool raising entropy in the fixed comparison; cover traffic filling a partial pool in one example |
| Claims | `e2e/claims.spec.ts` (15 tests) | NEG-1 against the live page; the Hamming distance re-derived *in the test* from the two hex dumps on screen; the filler length re-derived from the paper's formula; parts-sum-to-whole on header/payload/packet and instructions/filler; every failure path named on screen; retirement and no-op guards; the `[hidden]` cascade probe |
| Accessibility | `e2e/a11y.spec.ts` (2 tests) | WCAG 2.1 A/AA, zero violations and zero unexplained `incomplete` results, over ~40 driven states at 1280px and 380px |

The lab’s local Sphinx profile uses primitive known-answer tests and complete-packet round trips.
[BOLT #4](https://github.com/lightning/bolts/blob/master/04-onion-routing.md) publishes test vectors
for Lightning’s separate profile. The suite checks the classroom wrappers for ristretto255,
zero-nonce ChaCha20 and the truncated HMAC. It also checks the dependency directly for the
alternate-nonce ChaCha20 vector, full HMAC values and SHA-2 samples. The LIONESS permutation
and the assembled classroom packets have separate round-trip and property checks.

**Citations checked 15 November 2026:** the six rejected encodings are from
[RFC 9496 Appendix A.2, "Invalid Encodings"](https://www.rfc-editor.org/rfc/rfc9496.html#appendix-A.2)
— the first four non-canonical field encodings and the first two negative field elements it
lists. Appendix A.3 is "Group Elements from Uniform Byte Strings", a different table, and an
earlier revision of this README and the KAT comments cited it by mistake.

The accessibility gate is not the retired fleet template: it sets `reducedMotion` through
`emulateMedia` and asserts from inside the page that it took effect, injects nothing, opens every
disclosure through its own `<summary>`, drives every panel through its real tab button, and
asserts axe's `incomplete` bucket alongside `violations` — with an arithmetic composite-aware
contrast walk, a per-side non-text-contrast oracle, a reflow check and a keyboard-reachability
check for scrolling regions, none of which axe has a rule for.

The Challenge adds:

- 11 unit tests: scenarios worked out by hand and run with the lab's own code, the win and lose check, fresh scenarios, and every refused answer.
- 15 tests of the Python kit, which run with `npm test` and need only Python 3.10 or newer.
- 14 browser tests that run real Python in the page, with an axe check of the finished panel at three widths.
- `npm run test:challenge-mutations`, which makes 5 deliberate mistakes in the rules, one at a time, and requires a named test to fail for each. The record is `mutation-evidence-challenge.json`.

---

## Performance

Every figure is real cryptography in the browser, single-threaded.

| Operation | Cost |
|---|---|
| Build a 3-hop packet | 6 ristretto255 scalar multiplications + 3 LIONESS passes over 1024 bytes |
| Process one hop | 2 scalar multiplications (shared secret, blinding) + 1 LIONESS pass |
| Exhibit 6, largest configuration | 48 real packets over 3 hops each — roughly 1 second, built in chunks that yield to the event loop so the page keeps painting |

The dominant cost is the scalar multiplication, at roughly 2 ms per operation. Exhibit 6's
controls are capped at 8 senders × 2 messages × 2 cover packets deliberately: the ceiling is a
responsiveness budget, not a limit of the construction.

---

## Further reading

<!-- BEGIN GENERATED FURTHER READING -->

The research papers and specifications behind this lab: where each construction comes from, the attacks and analyses that test it, and the standards it follows. Each note says what that source adds to this lab.

- **Original mix-network paper.** David Chaum. Untraceable Electronic Mail, Return Addresses, and Digital Pseudonyms. Communications of the ACM 24(2), 1981, pp. 84-90. [doi:10.1145/358549.358563](https://doi.org/10.1145/358549.358563). Presents the public-key technique that hides who a participant communicates with, as well as what is said, over an unsecured network, with untraceable return addresses; the relays this lab peels are mixes in this sense.
- **Sphinx packet construction.** George Danezis, Ian Goldberg. Sphinx: A Compact and Provably Secure Mix Format. 2009 IEEE Symposium on Security and Privacy, 2009, pp. 269-282. [doi:10.1109/sp.2009.15](https://doi.org/10.1109/sp.2009.15). The original IEEE conference paper describing the mix packet format.
- **Attacks on Sphinx and its security proof.** Christiane Kuhn, Martin Beck, Thorsten Strufe. Breaking and (Partially) Fixing Provably Secure Onion Routing. 2020 IEEE Symposium on Security and Privacy, 2020, pp. 168-185. [doi:10.1109/SP40000.2020.00039](https://doi.org/10.1109/SP40000.2020.00039). Shows that the proof strategy behind Sphinx and HORNET is broken, with an attack that breaks anonymity completely and an explanation of a known one; Exhibit 7's path-length count and marked-payload run come from this paper.
- **Repaired Sphinx security proof.** Philip Scherer, Christiane Weis, Thorsten Strufe. Provable Security for the Onion Routing and Mix Network Packet Format Sphinx. Proceedings on Privacy Enhancing Technologies 2024(4), pp. 755-783. [doi:10.56553/popets-2024-0140](https://doi.org/10.56553/popets-2024-0140). Finds the Decisional Diffie-Hellman assumption insufficient for Sphinx, proves a slightly adapted Sphinx secure under Gap Diffie-Hellman, and gives the attack on sender privacy that the adaptations prevent; the page's note on what Sphinx does not prove links to this analysis.
- **BEAR and LION wide-block ciphers.** Ross Anderson, Eli Biham. Two Practical and Provably Secure Block Ciphers: BEAR and LION. Fast Software Encryption, 1996, pp. 113-120. [doi:10.1007/3-540-60865-6_48](https://doi.org/10.1007/3-540-60865-6_48). The paper behind the LIONESS permutation that this lab runs over the payload, the wide-block cipher that turns Exhibit 5's flipped payload byte into unrecognisable corruption instead of a mark that survives to the exit.
- **ristretto255 component.** H. de Valence, J. Grigg, M. Hamburg, I. Lovecruft, G. Tankersley, F. Valsorda. The ristretto255 and decaf448 Groups. RFC 9496, RFC Editor, 2023. [doi:10.17487/RFC9496](https://doi.org/10.17487/RFC9496). The group and encoding specification used by this implementation.
- **HMAC component.** H. Krawczyk, M. Bellare, R. Canetti. HMAC: Keyed-Hashing for Message Authentication. RFC 2104, 1997. [doi:10.17487/RFC2104](https://doi.org/10.17487/RFC2104). The keyed-hash authentication specification.
- **ChaCha20 routing-block stream.** Y. Nir, A. Langley. ChaCha20 and Poly1305 for IETF Protocols. RFC 8439, RFC Editor, 2018. [doi:10.17487/RFC8439](https://doi.org/10.17487/RFC8439). Section 2.3 specifies the ChaCha20 block and stream function used for routing blocks and filler in this teaching profile. The lab’s HMAC and LIONESS payload construction are separately described; it does not use the RFC’s combined ChaCha20-Poly1305 AEAD profile.

<!-- END GENERATED FURTHER READING -->

The page and this list share `src/reading.json`. Run `npm run reading:write` in the application directory after editing it; the build runs `npm run reading:check`. [The verification record](docs/doi-verification.json) records bibliographic metadata and editions. Existing cryptographic code and dated research claims are unchanged.

## Related demos

<!-- BEGIN GENERATED RELATED DEMOS -->

- [Feistel Forge](https://systemslibrarian.github.io/crypto-lab-feistel-forge/)
- [Blind Relay](https://systemslibrarian.github.io/crypto-lab-blind-relay/)
- [ChaCha20 Stream](https://systemslibrarian.github.io/crypto-lab-chacha20-stream/)
- [Curve Lens](https://systemslibrarian.github.io/crypto-lab-curve-lens/)
- [Ring Sign](https://systemslibrarian.github.io/crypto-lab-ring-sign/)
- [ORAM Vault](https://systemslibrarian.github.io/crypto-lab-oram-vault/)

<!-- END GENERATED RELATED DEMOS -->

---

*One of the browser demos in the [Crypto Lab](https://crypto-lab.systemslibrarian.dev/) suite.*

*"So whether you eat or drink or whatever you do, do it all for the glory of God." — 1 Corinthians 10:31*
