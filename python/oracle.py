"""The Sphinx Mix game: eight transmissions, and for each one the question how it ends.

An attacker recorded three packets on every link of their paths. Then all mixes restarted, so their
memories are empty. Now the attacker sends copies into the network, some of them changed. Your job is to
predict how each transmission ends, and which mix refuses it.

This file is a separate Python version of the game on the page. The Sphinx format is the same: the
chain of blinded group elements, the routing block of fixed length with its filler, a MAC for every
mix, and a payload under a wide-block cipher. The building blocks are different, because Python has no
ristretto255 and no ChaCha20. The group is a group of numbers modulo a prime, and the keystream is
SHAKE-256.
"""

import hmac
import secrets
from hashlib import sha512, shake_256

from labkit.scenario import Game, Outcome, Round, Rules

EXERCISES = ("how-does-it-end",)
MIXES = ["Mix A", "Mix B", "Mix C", "Mix D", "Mix E"]
PACKETS = ["P1", "P2", "P3"]
PARTS = ["beta", "gamma", "payload"]
CASES = 8
KINDS = ["delivered", "format rejected", "HMAC_FAIL", "REPLAY_DETECTED"]
ANSWERS = KINDS[:2] + [f"{code} at {mix}" for code in KINDS[2:] for mix in MIXES]
SHAPE = '"delivered", "format rejected", "HMAC_FAIL at Mix A" or "REPLAY_DETECTED at Mix A", with the name of the mix.'


def _read(item, place):
    if not isinstance(item, str) or item not in ANSWERS:
        raise ValueError(f"Item {place} of your list is not a possible ending: {SHAPE}")
    return item


RULES = Rules("transmission", SHAPE, _read, lambda prediction, answer: prediction == answer, lambda prediction: f'"{prediction}"')


# ---------- The Sphinx packet format ----------

# The 1024-bit prime of RFC 2409, section 6.2. The squares form a group of prime order Q. Real systems
# no longer use this size.
P = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD"
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF", 16)
Q, G = (P - 1) // 2, 4
K, MOST_HOPS = 16, 5  # the unit of the routing block, and the longest path
BETA, STREAM = (2 * MOST_HOPS + 1) * K, (2 * MOST_HOPS + 3) * K
END, PAYLOAD = bytes(K), 1024


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def _derive(name, secret):
    return hmac.digest(name, secret.to_bytes(128, "big"), "sha256")


def _stream(secret):
    return shake_256(_derive(b"stream", secret)).digest(STREAM)


def _mac(secret, beta):
    return hmac.digest(_derive(b"mac", secret), beta, "sha256")[:K]


def _blinding(alpha, secret):
    return int.from_bytes(sha512(alpha.to_bytes(128, "big") + secret.to_bytes(128, "big")).digest(), "big") % Q


def _wide(secret, data, rounds):
    """The whole payload under one key: the first 32 bytes and the rest change each other in turn."""
    key, head, rest = _derive(b"payload", secret), data[:32], data[32:]
    for number in rounds:
        label = key + bytes([number])
        if number % 2:
            rest = _xor(rest, shake_256(label + head).digest(len(rest)))
        else:
            head = _xor(head, hmac.digest(label, rest, "sha256"))
    return head + rest


def new_network():
    """Five mixes with a key pair, a routing name of 16 bytes, and an empty memory."""
    network = {}
    for mix in MIXES:
        private = secrets.randbelow(Q - 1) + 1
        network[mix] = {"private": private, "public": pow(G, private, P), "id": secrets.token_bytes(K), "seen": set()}
    return network


def new_packet(network, path, text):
    """The packet as every mix on the path will receive it, built from the inside out."""
    exponent, chain = secrets.randbelow(Q - 1) + 1, []
    for mix in path:
        alpha, secret = pow(G, exponent, P), pow(network[mix]["public"], exponent, P)
        chain.append((alpha, secret))
        exponent = exponent * _blinding(alpha, secret) % Q
    filler = b""
    for _, secret in chain[:-1]:  # what each mix will add at the end of the routing block
        filler = _xor(filler + bytes(2 * K), _stream(secret)[-len(filler) - 2 * K:])
    payload = END + len(text).to_bytes(2, "big") + text + bytes(PAYLOAD - K - 2 - len(text))
    beta = gamma = follows = None
    copies = []
    for mix, (alpha, secret) in reversed(list(zip(path, chain))):
        if follows is None:
            plain = END + secrets.token_bytes(K)
            plain += bytes(BETA - len(plain) - len(filler))
            beta = _xor(plain, _stream(secret)[:len(plain)]) + filler
        else:
            beta = _xor(follows + gamma + beta[:-2 * K], _stream(secret)[:BETA])
        gamma, follows, payload = _mac(secret, beta), network[mix]["id"], _wide(secret, payload, (1, 2, 3, 4))
        copies.insert(0, {"alpha": alpha, "beta": beta, "gamma": gamma, "payload": payload})
    return copies


def process(mix, packet):
    """What one mix does: check the MAC, then the memory, then unwrap one layer."""
    secret = pow(packet["alpha"], mix["private"], P)
    if not hmac.compare_digest(_mac(secret, packet["beta"]), packet["gamma"]):
        return "HMAC_FAIL", None
    tag = _derive(b"tag", secret)
    if tag in mix["seen"]:
        return "REPLAY_DETECTED", None
    mix["seen"].add(tag)
    plain = _xor(packet["beta"] + bytes(2 * K), _stream(secret))
    payload = _wide(secret, packet["payload"], (4, 3, 2, 1))
    alpha = pow(packet["alpha"], _blinding(packet["alpha"], secret), P)
    return plain[:K], {"alpha": alpha, "beta": plain[2 * K:], "gamma": plain[K:2 * K], "payload": payload}


def flipped(packet, part):
    """A copy with one random bit changed."""
    data = bytearray(packet[part])
    data[secrets.randbelow(len(data))] ^= 1 << secrets.randbelow(8)
    return {**packet, part: bytes(data)}


# ---------- Drawing the transmissions ----------

CARELESS = ["remembers_forged_copies", "changed_payload_looks_new", "memory_is_checked_first", "one_memory_for_all",
            "never_forgets", "mixes_check_the_payload", "a_refused_packet_leaves_no_trace"]


def follow(paths, sent, rule=None):
    """Follow the transmissions on paper. With `rule`, make one of the careless mistakes in CARELESS."""
    memory, endings = set(), []  # pairs of a mix and a packet
    for one in sent:
        for mix in one["forget"] if rule != "never_forgets" else ():
            memory = {entry for entry in memory if entry[0] != mix}
        packet, change, path = one["packet"], one["change"], paths[one["packet"]]
        path, before, ending = path[path.index(one["start"]):], set(memory), "delivered"
        for mix in path:
            touched = change is not None and change["before"] == mix
            name = packet
            if touched and change["part"] == "payload":
                ending = "format rejected"
                if rule == "mixes_check_the_payload":
                    ending = f"HMAC_FAIL at {mix}"
                    break
            if ending == "format rejected" and rule == "changed_payload_looks_new":
                name = packet + " changed"
            known = (mix, name) in memory
            if rule == "one_memory_for_all":
                known = mix == path[0] and any(entry[1] == packet for entry in before)
            broken = touched and change["part"] != "payload"
            if known and (not broken or rule == "memory_is_checked_first"):
                ending = f"REPLAY_DETECTED at {mix}"
                break
            if broken and rule != "remembers_forged_copies":
                ending = f"HMAC_FAIL at {mix}"
                break
            memory.add((mix, name))
            if broken:
                ending = f"HMAC_FAIL at {mix}"
                break
        if rule == "a_refused_packet_leaves_no_trace" and " at " in ending:
            memory = before
        endings.append(ending)
    return endings


def _pick(items):
    return items[secrets.randbelow(len(items))]


def _some_mixes(count):
    left = list(MIXES)
    return [left.pop(secrets.randbelow(len(left))) for _ in range(count)]


def _random_transmission(paths):
    packet = _pick(PACKETS)
    path = paths[packet]
    first = 0 if secrets.randbelow(2) else secrets.randbelow(len(path))
    change = {"part": _pick(PARTS), "before": _pick(path[first:])} if secrets.randbelow(5) < 3 else None
    return {"packet": packet, "start": path[first], "change": change, "forget": _some_mixes(1) if secrets.randbelow(5) == 0 else []}


def kind(ending):
    return ending.split(" at ")[0]


def allowed(kinds):
    """Each kind of ending comes one to three times. Nothing can be a replay before anything was sent."""
    return kinds[0] != "REPLAY_DETECTED" and all(1 <= list(kinds).count(one) <= 3 for one in KINDS)


def draw_scenario():
    """Draw the kinds of the endings first, then transmissions that end in this way. Start again until
    each of the seven careless rules is wrong somewhere."""
    while True:
        kinds = [_pick(KINDS) for _ in range(CASES)]
        if not allowed(kinds):
            continue
        paths, sent = {packet: _some_mixes(2 + secrets.randbelow(3)) for packet in PACKETS}, []
        for wanted in kinds:
            for _ in range(40):
                one = _random_transmission(paths)
                if kind(follow(paths, [*sent, one])[-1]) == wanted:
                    sent.append(one)
                    break
            else:
                break  # nothing found, for example a replay before any packet was accepted
        if len(sent) == CASES:
            right = follow(paths, sent)
            if all(follow(paths, sent, rule) != right for rule in CARELESS):
                return paths, sent


# ---------- Running it ----------

TEXT = b"one message for the exit"


def run_transmissions(paths, sent):
    """Send everything through one network, in order. The mixes keep their memory between them."""
    network = new_network()
    copies = {packet: new_packet(network, path, TEXT) for packet, path in paths.items()}
    by_id = {mix["id"]: name for name, mix in network.items()}
    outcomes = []
    for one in sent:
        for mix in one["forget"]:
            network[mix]["seen"].clear()
        here = one["start"]
        moving = copies[one["packet"]][paths[one["packet"]].index(here)]
        while True:
            if one["change"] and one["change"]["before"] == here:
                moving = flipped(moving, one["change"]["part"])
            result, following = process(network[here], moving)
            if result in ("HMAC_FAIL", "REPLAY_DETECTED"):
                why = (f"{here} recomputed the MAC of the routing block and it did not match, so it dropped the packet and remembered nothing."
                       if result == "HMAC_FAIL" else
                       f"The MAC was right, but {here} had already accepted a packet with the same shared secret, so it dropped this one.")
                outcomes.append(Outcome(f"{result} at {here}", why))
                break
            moving = following
            if result == END:
                data, size = moving["payload"], int.from_bytes(moving["payload"][K:K + 2], "big")
                intact = data[:K] == END and data[K + 2:K + 2 + size] == TEXT
                outcomes.append(Outcome(*(
                    ("delivered", f"Every mix on the way accepted it, and the exit {here} read the message.") if intact else
                    ("format rejected", f"Every mix on the way accepted it, but at the exit {here} the payload was noise, so the format check failed."))))
                break
            here = by_id[result]
    return outcomes


def create_game(exercise, scenario=None):
    if exercise not in EXERCISES:
        raise ValueError(f"choose one of: {', '.join(EXERCISES)}")
    paths, sent = scenario or draw_scenario()
    return Game(RULES, Round({"paths": paths, "transmissions": sent}, [f"transmission {number}" for number in range(1, len(sent) + 1)],
                             lambda: run_transmissions(paths, sent)))
