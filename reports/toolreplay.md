# issuegap report

Target: `brandynfisher/ToolReplay`

Found 6 unreported problem(s); suppressed 0.

## Findings

### [MEDIUM] sealed loader accepts an index gap that transcript parsing rejects

- Probe: `index-continuity`
- Location: `src/toolreplay/chain.py`
- Evidence: records with indices 0 and 2 seal and verify without complaint
- Fix: Check that link i has index i while recomputing the chain, so sealed files follow the same 0..n-1 rule as transcripts.

### [HIGH] hash chain has no working anchor, so removed records are undetectable

- Probe: `missing-chain-anchor`
- Location: `src/toolreplay/chain.py`
- Evidence: removing the middle record still verifies; dropping the last record still verifies (both should be reported as broken)
- Fix: Write a trailer with the record count and final head digest, check it in verify(), and enforce contiguous 0..n-1 indices.

### [MEDIUM] verify() has no way to check a head pinned outside the file

- Probe: `pinned-head`
- Location: `src/toolreplay/chain.py`
- Evidence: verify() accepts only links; an attacker who rewrites every record can recompute the whole chain
- Fix: Add an Anchor type with count and head, let verify(links, anchor) compare them, and return the computed head in VerifyResult so a caller can store it somewhere trusted.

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

### [MEDIUM] CLI crashes when the input path is not a readable file

- Probe: `unhandled-os-error`
- Location: `src/toolreplay/cli.py`
- Evidence: open() raising IsADirectoryError escaped cli.main() as IsADirectoryError; only FileNotFoundError is handled
- Fix: Catch OSError after FileNotFoundError and return the usage exit code with a short message.
