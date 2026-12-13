6. Sphinx Mix

crypto-lab-sphinx-mix · PRIVACY

Thesis. Changes to packet bytes demonstrate diffusion. Computational unlinkability is a property of a specified construction under an adversary model. Traffic observations can still reveal information about who is communicating.

Construction. Sphinx (Danezis & Goldberg, IEEE S&P 2009; eprint 2008/475). Fixed-size header regardless of path length, per-hop shared secret with the group element blinded at each hop, filler generation so header length never varies.

The per-hop HMAC covers the routing block β. The payload uses the LIONESS wide-block permutation, which typically spreads a change across the payload. The packet’s format checks and diffusion measurements do not establish end-to-end authenticity.

Free cross-link: LIONESS is an unbalanced four-round Feistel network. Sphinx's payload protection and §10's subject are the same construction doing different jobs — say so in both READMEs.

Use ristretto255, and do not call it X25519. RFC 7748's X25519 clamps scalars and operates on Montgomery x-coordinates in a fixed format; iterated blinding does not compose as plain scalar multiplication under clamping, which is exactly the algebra Sphinx's per-hop blinding chain requires. ristretto255 gives a prime-order group with no cofactor or clamping complications and is already vendored for DKG Gate, PSI Gate, Frozen Heart, Bulletproofs, and Icy DVRF. MATH.md states the group, the blinding-factor derivation, and why the clamped API is the wrong instantiation — that last paragraph is worth writing because the mistake is common in the wild.

Acts
Build a path. Three mixes. Watch the header construct in reverse, innermost layer first.
Peel. Each mix derives its shared secret, checks its header HMAC, decrypts its routing block, blinds the group element, forwards. Show input versus output as Hamming distance and a byte-distribution panel, not as "zero shared bytes" — two pseudorandom strings coincide at roughly one position in 256 by chance, so a zero-shared-bytes assertion is both false as a claim and flaky as a test. Coincidentally matching bytes are expected. The measurements do not establish computational unlinkability.
Fixed length. Add a fourth and fifth hop. The header stays exactly the same size. Show the filler that makes this work.
Replay. Resend a packet. The mix's seen-tag set catches it. REPLAY_DETECTED.
Tagging — two different failures, and the difference is the lesson.
Mutate a header byte: the next hop's HMAC fails and the packet dies there. HMAC_FAIL. Hop-by-hop integrity, checked by the network.
The header check does not cover the payload. The exit separately checks payload size, the 16-byte zero prefix and the declared message length. These checks establish whether the recovered bytes have the expected structure. End-to-end authenticity requires a separate authenticator under an appropriate key.
The lesson contrasts the hop-by-hop routing-block check with the exit’s payload format checks. Any tagging-resistance result depends on the construction and adversary model.
Timing correlation — the climax. Run the mixnet with one sender. Input and output correlate trivially; the anonymity set is 1 and every packet is traceable end to end despite every cryptographic check passing. Add senders, add cover traffic, switch from immediate forwarding to a pool mix with delays, and watch an anonymity-set entropy meter climb.

Negative claim (NEG-1). The packet length is fixed across the five supported route lengths. This rules out distinguishing those lengths by the packet size alone. The original zero-padding rule can still disclose route length to the exit, and traffic timing remains visible in the observer model. The sample’s diffusion and format checks do not establish anonymity or transfer a published proof to this teaching profile.

Failure codes. HMAC_FAIL · REPLAY_DETECTED · PATH_TOO_LONG · MALFORMED_HEADER · UNKNOWN_ROUTING_BLOCK

Repo description.

Browser demo: a Sphinx packet peeled across three mixes with real per-hop blinding and a header that never changes length — then one sender on a quiet network gets traced end to end with every cryptographic check green.
