"""Checks for the take-home kit. Run from the kit's folder: python3 -m unittest discover -s tests"""

import json
import unittest

from kit_checks import ROOT, FrameChecks, oracle, run_game

SCENARIOS = json.loads((ROOT / "fixtures" / "transmissions.json").read_text(encoding="utf-8"))["scenarios"]


class SphinxMixTests(FrameChecks, unittest.TestCase):
    EXERCISE = "how-does-it-end"
    SOLUTION = STARTER = "how_does_it_end.py"
    # In this program a mix remembers a packet before it has checked the MAC.
    CONTROL = ('                return f"HMAC_FAIL at {mix}"', '                accepted.add(packet)\n                return f"HMAC_FAIL at {mix}"')
    WRONG_ITEMS = (True, 1, "HMAC_FAIL", "HMAC_FAIL at Mix F", "Delivered", None, ["delivered"])

    def wrong(self, answer):
        return "delivered" if answer != "delivered" else "format rejected"

    def test_transmissions_worked_out_by_hand_are_reproduced(self):
        for one in SCENARIOS:
            with self.subTest(one["why"]):
                scenario = one["paths"], one["transmissions"]
                self.assertEqual([outcome.answer for outcome in oracle.run_transmissions(*scenario)], one["answers"])
                self.assertEqual(oracle.follow(*scenario), one["answers"])
                game = oracle.create_game(self.EXERCISE, scenario)
                self.assertEqual(self.program()(run_game.open_oracle(game)[0]), one["answers"])

    def test_every_scenario_makes_sense_and_catches_every_careless_rule(self):
        lists = set()
        for _ in range(30):
            paths, sent = oracle.draw_scenario()
            self.assertEqual(list(paths), oracle.PACKETS)
            for path in paths.values():
                self.assertTrue(2 <= len(path) <= 4 and len(set(path)) == len(path))
            for one in sent:
                path = paths[one["packet"]]
                if one["change"]:
                    self.assertGreaterEqual(path.index(one["change"]["before"]), path.index(one["start"]))
            right = oracle.follow(paths, sent)
            self.assertTrue(oracle.allowed([oracle.kind(ending) for ending in right]))
            for rule in oracle.CARELESS:
                self.assertNotEqual(oracle.follow(paths, sent, rule), right, rule)
            lists.add(tuple(right))
        self.assertEqual(len(lists), 30)

    def test_the_paper_answer_and_the_real_packets_agree(self):
        for _ in range(8):
            scenario = oracle.draw_scenario()
            self.assertEqual([outcome.answer for outcome in oracle.run_transmissions(*scenario)], oracle.follow(*scenario), scenario)

    def test_a_packet_has_one_size_and_every_layer_is_what_the_sender_built(self):
        network = oracle.new_network()
        for length in range(1, 6):
            path = oracle.MIXES[:length]
            copies = oracle.new_packet(network, path, b"hello")
            moving = copies[0]
            for number, mix in enumerate(path):
                self.assertEqual(moving, copies[number])
                self.assertEqual([len(moving[part]) for part in oracle.PARTS], [176, 16, 1024])
                following, moving = oracle.process(network[mix], moving)
                self.assertEqual(following, oracle.END if number == length - 1 else network[path[number + 1]]["id"])
            self.assertEqual(moving["payload"][16:23], b"\x00\x05hello")


if __name__ == "__main__":
    unittest.main()
