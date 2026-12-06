"""Each detector must fire on its vulnerable sample and stay silent on its
fixed sample. Run with: python3 -m unittest discover -s tests
"""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from steal_audit.detectors import DETECTOR_IDS, run_on_file, run_on_source

ROOT = os.path.join(os.path.dirname(__file__), "..")
VULNERABLE = os.path.join(ROOT, "samples", "vulnerable")
FIXED = os.path.join(ROOT, "samples", "fixed")

# detector_id -> sample file stem (samples/vulnerable/<stem>.sol, samples/fixed/<stem>.sol)
SAMPLES = {
    "unprotected-mint": "unprotected_mint",
    "unbounded-mint": "unbounded_mint",
    "reentrancy": "reentrancy",
    "signature-replay": "signature_replay",
    "unchecked-call": "unchecked_call",
    "proxy-init": "proxy_init",
    "spot-price-oracle": "spot_price_oracle",
    "share-inflation": "share_inflation",
    "tx-origin-auth": "tx_origin_auth",
    "dangerous-delegatecall": "dangerous_delegatecall",
}


def findings_for(directory, stem, detector_id):
    path = os.path.join(directory, stem + ".sol")
    return [f for f in run_on_file(path) if f.detector_id == detector_id]


class TestDetectorCoverage(unittest.TestCase):
    def test_every_detector_has_a_sample_pair(self):
        self.assertEqual(set(SAMPLES), set(DETECTOR_IDS))
        for stem in SAMPLES.values():
            self.assertTrue(os.path.isfile(os.path.join(VULNERABLE, stem + ".sol")), stem)
            self.assertTrue(os.path.isfile(os.path.join(FIXED, stem + ".sol")), stem)


class TestDetectorsFireOnVulnerable(unittest.TestCase):
    def test_each_detector_fires_on_its_vulnerable_sample(self):
        for detector_id, stem in SAMPLES.items():
            with self.subTest(detector=detector_id):
                hits = findings_for(VULNERABLE, stem, detector_id)
                self.assertGreaterEqual(len(hits), 1, f"{detector_id} did not fire on {stem}")
                for hit in hits:
                    self.assertEqual(hit.detector_id, detector_id)
                    self.assertIn(hit.severity, ("critical", "high", "medium", "low"))
                    self.assertGreater(hit.line, 0)
                    self.assertTrue(hit.title)
                    self.assertTrue(hit.scenario)
                    self.assertTrue(hit.fix)


class TestDetectorsSilentOnFixed(unittest.TestCase):
    def test_each_detector_silent_on_its_fixed_sample(self):
        for detector_id, stem in SAMPLES.items():
            with self.subTest(detector=detector_id):
                hits = findings_for(FIXED, stem, detector_id)
                self.assertEqual(hits, [], f"{detector_id} fired on fixed {stem}: {hits}")

    def test_fixed_directory_is_fully_clean(self):
        all_hits = []
        for stem in SAMPLES.values():
            all_hits.extend(run_on_file(os.path.join(FIXED, stem + ".sol")))
        self.assertEqual(all_hits, [], f"fixed samples produced findings: {all_hits}")


class TestDetectorBehaviour(unittest.TestCase):
    def test_comments_and_strings_do_not_trigger(self):
        source = """
        // SPDX-License-Identifier: MIT
        pragma solidity ^0.8.20;
        contract Commented {
            // function mint(address to, uint256 amount) external { }
            string public note = "ecrecover( tx.origin == owner";
            function ping() external pure returns (uint256) { return 1; }
        }
        """
        self.assertEqual(run_on_source(source), [])

    def test_self_service_withdraw_is_not_unprotected(self):
        source = """
        pragma solidity ^0.8.20;
        contract SelfService {
            mapping(address => uint256) public balances;
            function withdraw() external {
                uint256 amount = balances[msg.sender];
                balances[msg.sender] = 0;
                (bool ok, ) = msg.sender.call{value: amount}("");
                require(ok, "failed");
            }
        }
        """
        ids = {f.detector_id for f in run_on_source(source)}
        self.assertNotIn("unprotected-mint", ids)
        self.assertNotIn("reentrancy", ids)

    def test_findings_carry_location(self):
        hits = findings_for(VULNERABLE, "reentrancy", "reentrancy")
        self.assertEqual(hits[0].function, "withdraw")
        self.assertTrue(hits[0].file.endswith("reentrancy.sol"))


if __name__ == "__main__":
    unittest.main()
