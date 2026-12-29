# Seal registry

[`SealRegistry`](src/SealRegistry.sol) records which address submitted a fingerprint and when it was included in a block. Anyone can create or verify a seal without holding $SEAL. A seal makes no claim about authorship, model, quality or truth.

## Deployment

| Parameter | Value |
| --- | --- |
| Network | Ethereum mainnet, chain ID 1 |
| Application | `src/SealRegistry.sol` → `SealRegistry` |
| Constructor arguments | None |
| Deployment value | 0 ETH |
| Build | Solidity 0.8.26, Cancun, optimizer 200 runs, metadata bytecode hash disabled |
| Owner, initializer, linked libraries, external contracts | None |

The launch service deploys the single contract through its factory after independent review. The factory and launch wallet have no privileges. There is no token deployment or post-deployment configuration.

### After launch

The deployment team should verify the source and runtime on Ethereum and provide the confirmed address to the website operator. The operator should bind reads and receipt logs to chain ID 1 and that address. Confirm each new seal using the ID from the transaction's `Sealed` event. Other transactions can change the counter, and a hash lookup can return an older ID. Allow for chain reorganizations before treating a record as final.

## Recording and verifying a result

1. Hash the input and output separately with Keccak-256. Use the exact file bytes or the exact UTF-8 text, preserving whitespace, line endings and Unicode representation.
2. Call `seal(inputHash, outputHash, label)` with zero ETH. The transaction costs network gas only. The immediate caller becomes the creator, including when that caller is a contract wallet. The registry saves the fingerprint, creator, block timestamp in seconds and label.
3. Read `getSeal(id)` through a public RPC call. A zero creator means the ID is missing. Recompute with `computeHash(inputHash, outputHash, creator)` using the **stored creator**, then compare the returned bytes with the stored hash. No wallet or transaction is needed for these reads.

The fingerprint is `keccak256(abi.encode(bytes32("SEAL_V1"), inputHash, outputHash, creator))`. The four ABI words occupy 128 bytes. The tag is right-padded, the digests are unchanged and the address is left-padded. Label, ID, timestamp, network and registry address are outside the fingerprint.

IDs start at 1 and advance once per successful call. `sealCount()` returns the total. `sealIdByHash(hash)` returns the earliest ID, or 0 for an unknown hash. Identical submissions get separate records and events.

The label may be empty. The contract interprets the 80-character limit as 80 Unicode code points in valid UTF-8, including up to 80 four-byte characters. Combining marks count separately. The website handles trimming. The registry preserves accepted label bytes exactly.

## Local checks

The project needs only Foundry and the pinned compiler. Run these commands from the repository root to reproduce the seeded tests.

```sh
forge build
forge fmt --check
FOUNDRY_FUZZ_SEED=0x192cd800f484f0d381a2e9db1bdb4dd5be9b2a1bc1f65835c5d1921ecfc1a186 forge test --fuzz-runs 10000
```

The [tests](test/SealRegistry.t.sol) include fixed text and binary vectors computed outside Solidity. A zeroed 128-byte buffer received the tag at offset 0, the two Cast Keccak digests at offsets 32 and 64, and the 20-byte creator at offset 108. Cast hashed that buffer to obtain each expected fingerprint.

## Pre-deployment security review

The local review covered the source, compiled interface, bytecode and tests. No unresolved discrepancy with the requested behavior was found.

| Area | Review result |
| --- | --- |
| Write access | The ABI has one nonpayable write method and four views. Only `msg.sender` supplies the creator. There are no admin, upgrade, pause, edit, delete or fallback paths. |
| Record integrity | Checked counter increments select fresh IDs. Only an empty hash index is written. Duplicates preserve all previous records. Tests check event emitter, signature, indexed topics and encoded data. |
| Value and external calls | The registry makes no external calls and accepts no payments. It cannot recover assets sent or forced to its address. |
| Limits | Label validation inspects at most 80 code points before accepting or rejecting. Reads and writes never scan history. The timestamp must fit `uint64` before conversion. It describes block inclusion and plays no role in authorization. |
| Compatibility | The five functions and event match the requested ABI. The compiler suggests `pure` for `computeHash` because it reads no state. Its declared `view` preserves the website interface. The timestamp comparison and cast flagged by Forge are covered by the maximum-value and overflow tests. |

**Public data.** Input and output digests remain visible in transaction calldata. Original content stays off-chain when the caller supplies only digests and a descriptive label. Anyone can submit arbitrary digests or copy public ones under their own address. Labels are public and untrusted. Render them as plain text and never use them as identity evidence.

**Verification scope.** Local checks included a seeded 10,000-run append-only fuzz test, a gas report, a factory-style CREATE2 rehearsal and launch size and opcode checks. The runtime measured 2,346 bytes. A separate local comparison against JavaScript's fatal-mode UTF-8 `TextDecoder` and an 80-code-point limit agreed on all 2,051 cases. Independent launch review, deployment and live website integration remain separate steps. Slither and Mythril were not run locally.
