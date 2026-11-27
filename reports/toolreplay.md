# issuegap report

Target: `brandynfisher/ToolReplay`

Found 3 unreported problem(s); suppressed 0.

## Findings

### [HIGH] hash chain has no anchor, so removed records are undetectable

- Probe: `missing-chain-anchor`
- Location: `src/toolreplay/chain.py`
- Evidence: removing the middle record and re-sealing still verifies; dropping the last line still verifies (both should be reported as broken)
- Fix: Emit an optional trailer with the record count and final head digest, check it in verify(), and enforce contiguous 0..n-1 indices. For files without a trailer, print 'chain: intact (unanchored)' instead of a plain intact result.

### [MEDIUM] sealed records accept fields the digest does not cover

- Probe: `unauthenticated-fields`
- Location: `src/toolreplay/chain.py`
- Evidence: adding '_issuegap_probe' to every sealed line still verifies as intact; the digest covers only args, index, prev, response, tool
- Fix: Reject any field outside the allowed set in the sealed loader, or move to a versioned digest that hashes the whole canonical record minus the digest itself.

### [MEDIUM] malformed sealed JSONL crashes the CLI instead of returning a usage error

- Probe: `cli-error-contract`
- Location: `src/toolreplay/chain.py:119`
- Evidence: cli.main(['verify', ...]) raised uncaught JSONDecodeError: Expecting value: line 1 column 1 (char 0) for input 'not json\n'; documented contract is exit code 2
- Fix: Wrap json.loads() in the sealed loader and raise TranscriptError, then catch OSError/UnicodeDecodeError in cli.main() so every bad input returns exit code 2.
