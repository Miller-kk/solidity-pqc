# Third-party code

`src/mldsa/ZKNOX_*.sol` and `src/falcon/ZKNOX_*.sol` are vendored **unmodified** from the repositories below. The copyright headers of the files are untouched.

| Source | Commit | What | License |
| --- | --- | --- | --- |
| ZKNoxHQ/ETHDILITHIUM, branch `perf/dot-kernels` | 3c8a728 | ML-DSA-44 verifier and kernels, `helpers/f1600_170.hex`, the KAT vector | MIT |
| ZKNoxHQ/ETHFALCON, branch `exp/pq-verifier-gas` | 78e591f | Falcon-512 verifier (eight-lane) and kernels, `helpers/f1600_zknox.hex`, `test/falcon/vectors/falcon512_vectors.json` | MIT |
| 0xsequence/sstore2 | submodule | storing a key as contract code | MIT |
| ZKNOXHQ/InterfaceVerifier | submodule | `ISigVerifier` | MIT |
| foundry-rs/forge-std | submodule | tests | MIT / Apache-2.0 |

According to the upstream commit log, `helpers/f1600_170.hex` builds on the Keccak-f[1600] core of MuncleUscles/pq-ratchets (CC0-1.0 OR MIT OR Apache-2.0, MIT elected upstream).

`test/experimental/vectors/bonsai_kat.json` is `vectors/kat.json` of valargroup/bonsai at 59e93709de (zpq-blake2-160 0.4.0, Apache-2.0), reduced to the fields the test reads (name, valid, public key, message, context, signature) with `0x` prefixes added. `src/experimental/BonsaiVerifier.sol` is written here from that repository's specification; no code is taken from it.

`helpers/leansphincs.hex` and `src/experimental/lean/ILeanSphincs.sol`, `LeanSphincs.sol` are `evm/bytecode/leansphincs.hex` and `evm/src/` of ethereum/lean-sphincs at 8cc0d76; `helpers/leanxmss.hex` and `src/experimental/lean/ILeanXmss.sol`, `LeanXmss.sol` are the same files of ethereum/lean-xmss at 3b90ffe. Both MIT OR Apache-2.0, vendored unmodified. `test/experimental/vectors/lean_sphincs.json` and `lean_xmss.json` hold the `python_key0_1` vector of the upstream test suites.

## Changed after vendoring

- `test/mldsa/dilithiumKATS.t.sol`: the vector moved into `_vector()`, import paths.

## Written here

- `src/interfaces/`, `src/examples/`, `src/experimental/` (except `src/experimental/lean/`), `script/`, `js/`, `tools/`
- `src/falcon/Falcon512Verifier.sol`, `src/mldsa/MLDSA44Verifier.sol`, `src/slhdsa/SLHDSASHA2128sVerifier.sol`
- every test except `test/mldsa/dilithiumKATS.t.sol`
- `test/mldsa/vectors/mldsa44.json`, `test/slhdsa/vectors/slhdsa_sha2_128s.json`, `test/falcon/vectors/falcon512_noble.json`: generated with `@noble/post-quantum` (MIT) by the `gen.mjs` next to them.
