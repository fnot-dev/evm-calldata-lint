#!/usr/bin/env python3
"""Unit tests for evm-calldata-lint rules ECL001, ECL002, ECL003, and SARIF output."""

from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evm_calldata_lint as ecl


VULNERABLE_HOOK_SOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract VulnerableAccountHook {
    error Unauthorized();

    // Vulnerable: assumes execute(address,uint256,bytes) always has dynamic offset 0x60
    function preExecutionHook(bytes calldata callData) external view {
        address target = address(bytes20(callData[16:36]));
        bytes4 selector = bytes4(callData[132:136]);
        bytes memory inner = callData[136:];
        _policyCheck(target, selector, inner);
    }

    // Vulnerable: denylist / fallthrough without trailing revert
    function _policyCheck(address target, bytes4 selector, bytes memory data) internal pure {
        if (selector == 0x095ea7b3) {
            revert Unauthorized();
        } else if (selector == 0xa9059cbb) {
            revert Unauthorized();
        }
        // Unknown selector silently falls through!
    }

    function unsafePing(address target, bytes memory payload) external {
        target.call(payload);
    }
}
"""

SAFE_HOOK_SOL = """
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract SafeAccountHook {
    error Unauthorized();

    function preExecutionHook(bytes calldata callData) external pure {
        // Canonical ABI decoding handles arbitrary dynamic offsets safely
        (address target,, bytes memory inner) = abi.decode(callData[4:], (address, uint256, bytes));
        bytes4 selector = inner.length >= 4 ? bytes4(inner) : bytes4(0);
        _policyCheck(target, selector);
    }

    function _policyCheck(address, bytes4 selector) internal pure {
        if (selector == 0x40c10f19) {
            return;
        } else if (selector == 0xd0e30db0) {
            return;
        } else {
            revert Unauthorized();
        }
    }

    function safePing(address target, bytes memory payload) external {
        (bool ok, ) = target.call(payload);
        if (!ok) revert Unauthorized();
    }
}
"""


class TestEvmCalldataLint(unittest.TestCase):
    def test_detects_ecl001_hardcoded_dynamic_slice(self):
        findings = ecl.scan_solidity_source(VULNERABLE_HOOK_SOL, "Vulnerable.sol")
        ecl1 = [f for f in findings if f.rule_id == "ECL001"]
        self.assertEqual(len(ecl1), 2)
        self.assertEqual(ecl1[0].function, "preExecutionHook")

    def test_detects_ecl002_selector_fallthrough(self):
        findings = ecl.scan_solidity_source(VULNERABLE_HOOK_SOL, "Vulnerable.sol")
        ecl2 = [f for f in findings if f.rule_id == "ECL002"]
        self.assertEqual(len(ecl2), 1)
        self.assertEqual(ecl2[0].function, "_policyCheck")

    def test_detects_ecl003_unchecked_low_level_call(self):
        findings = ecl.scan_solidity_source(VULNERABLE_HOOK_SOL, "Vulnerable.sol")
        ecl3 = [f for f in findings if f.rule_id == "ECL003"]
        self.assertEqual(len(ecl3), 1)
        self.assertEqual(ecl3[0].function, "unsafePing")

    def test_safe_hook_produces_zero_findings(self):
        findings = ecl.scan_solidity_source(SAFE_HOOK_SOL, "Safe.sol")
        self.assertEqual(findings, [])

    def test_comments_do_not_trigger_false_positives(self):
        commented = "// bytes4 sel = bytes4(callData[132:136]);\n/* target.call(data); */\ncontract Empty {}\n"
        self.assertEqual(ecl.scan_solidity_source(commented, "Comments.sol"), [])

    def test_directory_scan_and_sarif_output(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "Vuln.sol").write_text(VULNERABLE_HOOK_SOL, encoding="utf-8")
            (root / "Safe.sol").write_text(SAFE_HOOK_SOL, encoding="utf-8")
            findings = ecl.scan_path(root)
            self.assertEqual(len(findings), 4)
            sarif = ecl.to_sarif(findings)
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["results"]), 4)


if __name__ == "__main__":
    unittest.main()
