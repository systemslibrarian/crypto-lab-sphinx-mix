def predict(scenario) -> list[str]:
    info = scenario.info()
    memory = {}  # for each mix, the packets that it has accepted
    answers = []
    for one in info["transmissions"]:
        for mix in one["forget"]:
            memory[mix] = set()
        path = info["paths"][one["packet"]]
        answers.append(follow(one["packet"], path[path.index(one["start"]):], one["change"], memory))
    return answers


def follow(packet, mixes, change, memory):
    ending = "delivered"
    for mix in mixes:
        accepted = memory.setdefault(mix, set())
        if change and change["before"] == mix:
            if change["part"] == "payload":
                # No mix checks the payload. The change only shows at the exit.
                ending = "format rejected"
            else:
                # The MAC comes first. A mix remembers nothing about a packet that fails here.
                return f"HMAC_FAIL at {mix}"
        if packet in accepted:
            # The tag comes from the shared secret, so a changed payload does not hide the packet.
            return f"REPLAY_DETECTED at {mix}"
        accepted.add(packet)
    return ending
