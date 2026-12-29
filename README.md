# `evm-calldata-lint`

Zero-dependency static security analyzer for **Solidity smart-account modules, ERC-6900 / ERC-7579 / ERC-4337 execution hooks, and guard contracts**.

Flags **ABI dynamic-offset parser differentials** and **selector guard silent fallthroughs** that slip past generic Solidity linters.

## Background: ABI Dynamic-Offset Parser Differentials

When an ERC-6900 / ERC-4337 smart account forwards raw `msg.data` to a `preExecutionHook` before executing `execute(address target, uint256 value, bytes calldata data)`:

- A hook slicing fixed byte offsets such as `bytes4(callData[132:136])` implicitly assumes the ABI dynamic offset pointer for `bytes data` is canonically `0x60` (`96`).
- However, Solidity's `abi.decode` / external ABI dispatcher accepts **any valid dynamic offset `>= 0x60`** (for example `0x80` with 32 bytes of decoy padding at `[100:132]`).
- As a result, `callData[132:136]` reads attacker-controlled decoy bytes while the smart account actually executes the real `bytes data` payload starting at the shifted offset.

## Rules

| Rule | Severity | Pattern Detected |
| :--- | :---: | :--- |
| `ECL001` | `HIGH` | Hardcoded calldata slice (`callData[132:136]`) or `calldataload(offset)` at fixed byte offset `>= 68` assuming canonical dynamic ABI layout |
| `ECL002` | `MEDIUM` | Hook/guard function branching on multiple `selector == ...` (`else if`) without a trailing catch-all `revert` (allowlist violation) |
| `ECL003` | `MEDIUM` | Unchecked low-level `.call(...)` / `.delegatecall(...)` / `.staticcall(...)` return boolean |

## Quick Start

```bash
# Scan a Solidity file or entire contracts/ directory
python evm_calldata_lint.py ./contracts

# Fail CI pipeline on HIGH or MEDIUM findings
python evm_calldata_lint.py ./contracts --fail-on medium

# Export GitHub Code Scanning SARIF v2.1.0
python evm_calldata_lint.py ./contracts --format sarif > results.sarif
```

## Running Tests

```bash
python -m unittest discover -v
```

## License

MIT
