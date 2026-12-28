def predict(scenario) -> list[str]:
    info = scenario.info()
    answers = []

    for packet, path in info["paths"].items():
        print(packet, "goes through", " -> ".join(path))

    for number, one in enumerate(info["transmissions"], 1):
        print(number, one["packet"], "enters at", one["start"], "| change:", one["change"], "| forgets first:", one["forget"])

        # TODO: follow the packet from mix to mix. Which mix refuses it, and with which code?
        # The endings are "delivered", "format rejected", "HMAC_FAIL at Mix A" and
        # "REPLAY_DETECTED at Mix A", with the name of the right mix.
        answers.append("delivered")

    # One ending for each transmission, in this order.
    # For now this says that every packet arrives.
    return answers
