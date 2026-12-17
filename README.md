# solidity-pqc

[![test](https://github.com/Miller-kk/solidity-pqc/actions/workflows/test.yml/badge.svg)](https://github.com/Miller-kk/solidity-pqc/actions/workflows/test.yml)

Post-quantum signature verification for the EVM, behind one interface. Three schemes, standard key and signature encodings, [ERC-7913](https://eips.ethereum.org/EIPS/eip-7913) verifiers.

> **Unaudited research code. Do not use it to protect real funds.**

```solidity
bytes memory key = verifier.register(publicKey);            // once per key
bytes4 result = verifier.verify(key, hash, signature);      // 0x024ad318 if valid
```

`verifier` is any of the three contracts below. An account changes scheme by pointing at another verifier; its own code stays the same ([example](src/examples/PQSigner.sol)).

| Verifier | Standard | Public key | Signature | Execution gas | Whole transaction |
| --- | --- | ---: | ---: | ---: | ---: |
| `Falcon512Verifier` | NIST round 3 (FIPS 206 not final) | 897 B | 666 B | 334,549 | 371,485 |
| `MLDSA44Verifier` | FIPS 204 | 1,312 B | 2,420 B | 730,649 | 791,489 |
| `SLHDSASHA2128sVerifier` | FIPS 205 | 32 B | 7,856 B | 716,522 | 864,462 |

Gas is what `forge test -vv` prints for one verification with every contract cold: execution, and execution + calldata + the 21,000 base. Falcon is measured with the signature expanded off chain (see below); a compressed signature costs 495,297 / 528,349.

Falcon and ML-DSA are lattice-based, SLH-DSA is hash-based. Pick Falcon for gas, ML-DSA for a finalized standard, SLH-DSA if you only want to rely on hash functions.

## Install

```bash
npm install solidity-pqc
```

The vendored kernels import two small libraries by remapping, so a Foundry project needs:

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

An account only needs the interface:

```solidity
import {IPQVerifier} from "solidity-pqc/interfaces/IPQVerifier.sol";
```

## Use

Deploy the verifiers once per chain, then share them. Nothing is deployed for you yet: there are no canonical addresses.

```bash
forge script script/Deploy.s.sol --rpc-url <url> --broadcast --private-key <key>
```

`script/PQDeploy.sol` is the same deployment as a library, for your own scripts and tests.

Then, in an account:

```solidity
contract Account {
    IPQVerifier immutable verifier;
    bytes key;

    constructor(IPQVerifier verifier_, bytes memory publicKey) {
        verifier = verifier_;
        key = verifier_.register(publicKey);
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return verifier.verify(key, hash, signature) == 0x024ad318 ? bytes4(0x1626ba7e) : bytes4(0xffffffff);
    }
}
```

Off chain, sign with any implementation of the standard. The tests use [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum):

```js
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
const { publicKey, secretKey } = ml_dsa44.keygen(seed);   // publicKey -> register()
const signature = ml_dsa44.sign(hash, secretKey);         // -> verify()
```

Each verifier also has `verifyMessage` for messages that are not 32 bytes (and, for ML-DSA and SLH-DSA, a context string).

### Falcon signatures

`Falcon512Verifier` accepts the compressed signature a Falcon library produces, padded to 666 bytes or not. Decoding it on chain costs about 160k gas, so it also accepts the same signature already decoded (1,064 bytes), and `js/falcon512.mjs` does the decoding:

```js
import { falcon512 } from '@noble/post-quantum/falcon.js';
import { expandSignature } from 'solidity-pqc/js/falcon512.mjs';
const signature = expandSignature(falcon512.sign(hash, secretKey));
```

## What is whose

The Falcon and ML-DSA verification kernels are ZKNox's optimized branches of [ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) and [ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM), vendored unmodified ([THIRD_PARTY.md](THIRD_PARTY.md)). The cost of the verification arithmetic is their work.

Written here, around those kernels:

- **Standard inputs.** The kernels take keys and signatures in forms computed off chain by their own Python tools. `register` computes those forms on chain from the standard public key: for ML-DSA-44 ExpandA, NTT(t1 · 2^13) and tr; for Falcon-512 the partial NTT of h. Both are tested byte for byte against what the upstream tools produced. The Falcon verifier also decodes standard signatures.
- **Keys that are what they claim.** The upstream ML-DSA verifier accepts any expanded key of the right shape, and a malformed one verifies forgeries. Here a key exists only as the output of `register`, and `verify` refuses anything else.
- **Keys out of calldata.** The ML-DSA expanded key is 21 KB. Upstream sends it with every verification; here it is stored once as contract code.

  | One ML-DSA-44 verification | Today | With calldata at 64 gas/byte (EIP-7976) |
  | --- | ---: | ---: |
  | Upstream (key in calldata) | 1,058,527 | 1,544,968 |
  | `MLDSA44Verifier` | 791,489 | 791,489 |

- **`SLHDSASHA2128sVerifier`**, written from FIPS 205. No state and no helper contract: every hash is SHA-256 through the precompile, about 2,100 calls per verification. Unlike the other two, nobody but its author has reviewed it.

Registration is not free: about 8.3M gas for an ML-DSA-44 key and 0.78M for a Falcon-512 key (execution, once per key). For ML-DSA that pays for itself after about 31 verifications at today's calldata price, about 11 with EIP-7976. SLH-DSA registration stores nothing.

## Things to know before using it

- **No domain binding.** A verifier checks a signature over `hash` and nothing else. The account must make `hash` commit to the chain and to itself (an EIP-712 digest, an ERC-4337 userOpHash), or a signature is also valid elsewhere.
- **`verify` only accepts keys from `register`** (Falcon and ML-DSA). Anything else returns `0xffffffff`.
- **A Falcon signature has more than one accepted encoding**: compressed, compressed and zero-padded to 666 bytes, and expanded. Do not use signature bytes as a unique identifier.
- **Two Keccak helper contracts.** Falcon and ML-DSA hash through a Keccak-f[1600] helper deployed from the runtime bytecode in `helpers/`. The deploy script handles it; the kernels check the helper's code hash.
- **Compiler settings matter.** The gas figures are for the profile above, and the kernels are close to the 24,576-byte contract size limit. Deploy the verifiers as they are and call them; do not inherit from them.
- **Test vectors.** Falcon: the 100 NIST round-3 KATs and noble. ML-DSA: noble and one upstream KAT. SLH-DSA: noble only. No ACVP vectors yet.

## Running the tests

```bash
git submodule update --init
forge test -vv
```

To regenerate the noble vectors, run the `gen.mjs` next to each vector file (they need `@noble/post-quantum`).

## License

MIT. Vendored code keeps its own notices, see [THIRD_PARTY.md](THIRD_PARTY.md).
