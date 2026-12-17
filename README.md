# solidity-pqc

[![test](https://github.com/Miller-kk/solidity-pqc/actions/workflows/test.yml/badge.svg)](https://github.com/Miller-kk/solidity-pqc/actions/workflows/test.yml)

Post-quantum signature verification for the EVM. Signature formats and verification algorithms are the standard ones; this repository collects the cheapest public implementations and puts them in a form that is easy to use.

> **Unaudited research code. Do not use it to protect real funds.**

## What is in here

| Algorithm | Standard | Execution gas | Whole transaction | Signature | Test vectors |
| --- | --- | ---: | ---: | ---: | --- |
| Falcon-512 | NIST round 3 (FIPS 206 not final) | 335,303 | 388,823 | 666 B | 100 NIST KATs |
| ML-DSA-44 | FIPS 204 | 727,159 | 787,719 | 2,420 B | 4 from noble, 1 upstream KAT |
| SLH-DSA-SHA2-128s | FIPS 205 | 716,570 | 864,510 | 7,856 B | 4 from noble |

Numbers are what `forge test -vv` prints. Whole transaction = execution + calldata + the 21,000 base.

Falcon and ML-DSA are lattice-based, SLH-DSA is hash-based. Pick Falcon for gas, ML-DSA for a finalized standard, SLH-DSA if you only want to rely on hash functions.

The Falcon and ML-DSA verification kernels are ZKNox's optimized branches of [ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) and [ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM), vendored unmodified ([THIRD_PARTY.md](THIRD_PARTY.md)). The gas figures for those two are their work, not ours.

## What this repository adds

### ML-DSA-44 key registration

The upstream ML-DSA verifier takes a 21 KB expanded public key in the calldata of every verification, and never checks that it was derived from a real public key. `MLDSA44CodeKey` changes both.

```solidity
address pointer = codeKey.register(publicKey);        // 1312-byte FIPS 204 public key, once per key
bytes4 ok = codeKey.verify(pointer, hash, signature);  // every verification after that
```

- **`register` expands the public key on chain.** It computes ExpandA, NTT(t1 · 2^13) and tr itself and stores the result as contract code, so a registered pointer always holds the expansion of a real public key. The output matches the upstream Python expansion byte for byte (tested).
- **The key no longer travels in calldata.**

| One ML-DSA-44 verification | Today | With calldata at 64 gas/byte (EIP-7976) |
| --- | ---: | ---: |
| Upstream (key in calldata) | 1,054,854 | 1,544,968 |
| `MLDSA44CodeKey` | 787,719 | 787,719 |

Registration costs about 8.3M gas (execution), once per key. It pays for itself after about 31 verifications at today's prices, about 11 with EIP-7976. For a key used fewer times than that, the upstream calldata form is cheaper.

### SLH-DSA-SHA2-128s

`src/slhdsa/SLHDSASHA2128s.sol` is a verifier written here from FIPS 205. It takes the 32-byte public key as is, and has no state and no helper contract: every hash is SHA-256 through the precompile. One verification makes about 2,100 SHA-256 calls, so most of the gas is the precompile's call price, and with a 7,856-byte signature the EIP-7976 calldata floor alone is 537,352 gas.

Unlike the other two, this verifier has not been reviewed by anyone but its author.

## Install

```bash
npm install solidity-pqc
```

The vendored sources import two small libraries by remapping, so a Foundry project needs:

```toml
# foundry.toml
libs = ["node_modules"]
solc_version = "0.8.30"
evm_version = "osaka"
optimizer = true
optimizer_runs = 1000000
via_ir = true
remappings = [
  "solidity-pqc/=node_modules/solidity-pqc/src/",
  "sstore2/=node_modules/solidity-pqc/lib/sstore2/contracts/",
  "InterfaceVerifier/=node_modules/solidity-pqc/lib/InterfaceVerifier/src/",
]
```

```solidity
import {ZKNOX_falcon8} from "solidity-pqc/falcon/ZKNOX_falcon8.sol";
import {MLDSA44CodeKey} from "solidity-pqc/mldsa/MLDSA44CodeKey.sol";
import {SLHDSASHA2128s} from "solidity-pqc/slhdsa/SLHDSASHA2128s.sol";
```

Deploy each verifier as its own contract and call it; do not inherit from it. The ML-DSA and Falcon verifiers are close to the 24,576-byte contract size limit and only reach the gas figures above with these compiler settings.

## Things to know before using it

- **Only use ML-DSA pointers that `register` created.** `verify` does not check where a pointer came from (that would be a storage read per verification). An account checks `registered(pointer)` once, when it stores the pointer, and from then on only passes the pointer it stored.
- **Falcon-512 takes its key in calldata.** The key is 1 KB, so storing it gains nothing. Binding the key to an account (storing its hash) is the caller's job.
- **No domain binding.** None of the verifiers binds a chain id, a contract address or a nonce. The calling account must put them in the message it has signed.
- **Two Keccak helper contracts.** Falcon and ML-DSA hash through a Keccak-f[1600] helper deployed once per chain from the runtime bytecode in `helpers/`, and passed to the verifier's constructor. They currently use different helpers.
- **Compiler settings matter.** The figures above are for the profile in `foundry.toml` (IR pipeline, 1,000,000 optimizer runs).
- **The three verifiers do not share an interface yet.** Falcon takes word arrays, ML-DSA a pointer, SLH-DSA bytes.

## Running the tests

```bash
git submodule update --init
forge test -vv
```

To regenerate the noble vectors: `test/mldsa/vectors/gen.mjs` and `test/slhdsa/vectors/gen.mjs` (they need `@noble/post-quantum`).

## License

MIT. Vendored code keeps its own notices, see [THIRD_PARTY.md](THIRD_PARTY.md).
