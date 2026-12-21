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
| `SLHDSASHA2128sVerifier` | FIPS 205 | 32 B | 7,856 B | 661,447 | 809,387 |

Gas is what `forge test -vv` prints for one verification with every contract cold: execution, and execution + calldata + the 21,000 base. Falcon is measured with the signature expanded off chain (see below); a compressed signature costs 495,297 / 528,349.

Against calling the upstream verifiers directly, a verification transaction costs 25% less for ML-DSA-44 (49% less once calldata is priced at 64 gas per byte) and 4% less for Falcon-512, because keys no longer travel in calldata. The arithmetic is the same; see [the comparison](#compared-with-the-upstream-verifiers).

Falcon and ML-DSA are lattice-based, SLH-DSA is hash-based. Pick Falcon for gas, ML-DSA for a finalized standard, SLH-DSA if you only want to rely on hash functions.

## Cost in ETH

Gas times the gas price. A verification transaction at three gas prices:

| One verification | Gas | at 0.1 gwei | at 1 gwei | at 10 gwei |
| --- | ---: | ---: | ---: | ---: |
| Falcon-512, expanded signature | 371,485 | 0.000037 ETH | 0.000371 ETH | 0.003715 ETH |
| Falcon-512, compressed signature | 528,349 | 0.000053 ETH | 0.000528 ETH | 0.005283 ETH |
| ML-DSA-44 | 791,489 | 0.000079 ETH | 0.000791 ETH | 0.007915 ETH |
| SLH-DSA-SHA2-128s | 809,387 | 0.000081 ETH | 0.000809 ETH | 0.008094 ETH |
| A plain ETH transfer, for scale | 21,000 | 0.000002 ETH | 0.000021 ETH | 0.00021 ETH |

Registering a key, once: about 0.0070 ETH for ML-DSA-44 and 0.0008 ETH for Falcon-512 at 1 gwei (execution gas of `register`, below). SLH-DSA registration stores nothing.

These are L1 figures for a transaction that does nothing but verify. On a rollup, execution is priced by the rollup and the signature bytes by its data cost, so the ratio between schemes changes: signature size matters more there.

The gas numbers come from the test suite, which measures each verifier with every contract cold. `forge test --match-test test_gas -vv` prints:

```
  Falcon-512 register (once per key, execution): 779525
  Falcon-512 verify, compressed signature
    execution 495297 calldata 12052
    transaction 528349 EIP-7976 floor 76552
  Falcon-512 verify, expanded signature
    execution 334549 calldata 15936
    transaction 371485 EIP-7976 floor 103176
  ML-DSA-44 register (once per key, execution): 6980946
  ML-DSA-44 verify
    execution 730649 calldata 39840
    transaction 791489 EIP-7976 floor 189192
  ML-DSA-44 upstream, key in calldata
    execution 728859 calldata 308668
    transaction 1058527 EIP-7976 floor 1544968
  SLH-DSA-SHA2-128s
    execution 661447 calldata 126940
    transaction 809387
```

`transaction` is execution + calldata + 21,000. `EIP-7976 floor` is the minimum the same transaction would cost with calldata priced at 64 gas per byte.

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

## Compared with the upstream verifiers

The Falcon and ML-DSA verification kernels are ZKNox's optimized branches of [ETHFALCON](https://github.com/ZKNoxHQ/ETHFALCON) and [ETHDILITHIUM](https://github.com/ZKNoxHQ/ETHDILITHIUM), vendored unmodified ([THIRD_PARTY.md](THIRD_PARTY.md)). The cost of the verification arithmetic is their work; this repository does not make it faster. What it changes is everything around the kernels:

| | Upstream verifier, used directly | Here |
| --- | --- | --- |
| Public key input | A form computed off chain by upstream's Python tools (ML-DSA: 21 KB expanded key; Falcon: partial NTT of h) | The standard public key; `register` computes that form on chain |
| Is the key a real public key? | ML-DSA: not checked. Any blob of the right shape is accepted, coefficients are not range-checked, and a malformed key verifies forgeries | A key exists only as the output of `register`; `verify` refuses anything else |
| Where the key lives | In the calldata of every verification | Stored once as contract code |
| Falcon signature input | 32 words in upstream's own layout | The standard compressed signature, or the same decoded off chain by `js/falcon512.mjs` |
| Interface | Different per scheme | `register` + ERC-7913 `verify` on all three |
| ML-DSA-44, one verification | 1,058,527 gas | 791,489 gas (-25%) |
| ML-DSA-44 with calldata at 64 gas/byte (EIP-7976) | 1,544,968 gas | 791,489 gas (-49%) |
| Falcon-512, one verification | 388,823 gas | 371,485 gas (-4%) |
| Hash-based option | none | `SLHDSASHA2128sVerifier`, written from FIPS 205 |
| Deployment | per-repository scripts, Python environment | one `forge script` |
| Running the tests | needs FFI and a Python virtualenv | `forge test`, no FFI |

Both `register` functions are tested byte for byte against what the upstream tools produced: the ML-DSA expansion on the upstream KAT key, the Falcon key form on NIST KAT keys.

The gas differences come from calldata, not from arithmetic: the same kernel runs in both columns. They are paid for at registration, about 7.0M gas for an ML-DSA-44 key and 0.78M for a Falcon-512 key, once. For ML-DSA that is recovered after about 26 verifications at today's calldata price, about 9 with EIP-7976. For a key used fewer times than that, the upstream calldata form is cheaper.

`SLHDSASHA2128sVerifier` has no state and no helper contract: every hash is SHA-256 through the precompile, about 2,100 calls per verification. Unlike the other two, nobody but its author has reviewed it.

## Experimental: Bonsai (Zcash)

`src/experimental/BonsaiVerifier.sol` verifies Bonsai (`ZPQ-B2SB-160`) signatures, the hash-based scheme Zcash uses for transparent outputs since NU8 (ZIP 273 / 274), as specified by [valargroup/bonsai](https://github.com/valargroup/bonsai) 0.4.0. Same interface as the others: a 40-byte public key, a 7,812-byte signature.

| | Execution gas | Whole transaction |
| --- | ---: | ---: |
| `BonsaiVerifier` | 6,897,688 | 7,045,292 |

**This is not a scheme to choose for an EVM account.** It costs about 19 times what Falcon-512 does here. Bonsai hashes with BLAKE2s, which the EVM has no precompile for, so the ~650 compressions of a verification run as contract code, about 10,000 gas each. It is in this repository for one purpose: checking, on an EVM chain, a signature made by a Zcash key.

- All 36 cases of the reference `kat.json` give the reference verdict: 11 valid signatures in both key modes, with and without context, and 25 rejections (wrong digit sum, leading bit set, changed randomizer, secret, path, counter, context, key, length).
- Nodes are 20 bytes: the reference targets 160-bit classical preimage resistance, not the same level as the three verifiers above. Its README says parts of the construction still require review.
- A Bonsai key has a signing budget (512 one-time keys in regular mode, 65,536 in custody mode). That is the signer's to keep; the verifier does not see it.
- The contract is generated: `python3 tools/gen_bonsai.py` writes it from `tools/BonsaiVerifier.sol.in`, deriving the unrolled BLAKE2s rounds from the RFC 7693 permutation table.
- It must be compiled with the legacy pipeline (`via_ir = false`) at about 20,000 optimizer runs; the IR pipeline fails on the unrolled compression. `foundry.toml` does this with a compiler profile restricted to that file. It is not part of `script/Deploy.s.sol`.

## Experimental: leanSPHINCS and leanXMSS (Ethereum Foundation)

The verifiers of [ethereum/lean-sphincs](https://github.com/ethereum/lean-sphincs) and [ethereum/lean-xmss](https://github.com/ethereum/lean-xmss), vendored unmodified for comparison. Both are hash-based schemes redesigned around Keccak-256, with Lean 4 proofs of their security; leanSPHINCS is the signature [EIP-8288](https://eips.ethereum.org/EIPS/eip-8288) (draft) aggregates for transactions, leanXMSS the one the consensus-layer drafts use. **Both are under audit upstream and may change: do not use them for real funds.**

| | Public key | Signature | Execution gas | Whole transaction |
| --- | ---: | ---: | ---: | ---: |
| leanSPHINCS | 40 B | 6,772 B | 86,639 | 296,890 |
| leanXMSS | 40 B | 2,264 B | 24,159 | 117,250 |

Here the whole transaction is the EIP-7623 calldata floor (10 gas per token), which is above execution + calldata (217,995 and 83,659) for signatures this size. With calldata at 64 gas per byte (EIP-7976) it is 475,912 and 187,144.

- They are not behind this repository's interface. They take a 40-byte message, not a 32-byte hash, and are called as upstream defines them: `verify(pk, message, sig)` returns a `bool`.
- The bytecode is upstream's Geas output, deployed from `helpers/leansphincs.hex` and `helpers/leanxmss.hex`. `src/experimental/lean/` holds upstream's interfaces and the libraries that check its code hash (commits in [THIRD_PARTY.md](THIRD_PARTY.md)). They are not part of `script/Deploy.s.sol`.
- leanSPHINCS is stateless, with a limit of about 130,000 signatures per key in its standard profile. leanXMSS is stateful: one signature per leaf index, and two signatures at one index break the key. Neither limit can be seen by a verifier.
- `test/experimental/Lean.t.sol` checks one upstream test vector of each: it verifies, and a byte flipped every 61 bytes of the signature, or in any byte of the key or the message, is refused.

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
