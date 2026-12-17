// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IPQVerifier, IERC7913SignatureVerifier} from "../interfaces/IPQVerifier.sol";

/// @notice SLH-DSA-SHA2-128s signature verification (FIPS 205, category 1).
///         n = 16, h = 63, d = 7, h' = 9, a = 12, k = 14, lg_w = 4, m = 30:
///         32-byte public key (PK.seed || PK.root), 7856-byte signature
///         (R || SIG_FORS || SIG_HT). Stateless, no storage, no helper contract:
///         every hash is SHA-256 through the precompile at address 2.
/// @dev    Pure verification (slh_verify, Alg. 24): the message is bound as
///         M' = 0x00 || len(ctx) || ctx || M. No chain id, contract or nonce is
///         bound here; the calling account puts them in the message.
contract SLHDSASHA2128sVerifier is IPQVerifier {
    uint256 internal constant SIG_BYTES = 7856;

    error BadPublicKey();

    /// @notice The 32-byte public key is its own key: nothing is stored.
    function register(bytes calldata publicKey) external pure returns (bytes memory) {
        if (publicKey.length != 32) revert BadPublicKey();
        return publicKey;
    }

    /// @return true if `signature` is a valid signature of `m` with context `ctx`
    ///         under `pk`; false for an invalid signature or malformed lengths.
    function verifyMessage(bytes calldata pk, bytes calldata m, bytes calldata signature, bytes calldata ctx)
        external
        view
        returns (bool)
    {
        if (ctx.length > 255) return false;
        return _verify(pk, signature, abi.encodePacked(bytes1(0), bytes1(uint8(ctx.length)), ctx, m));
    }

    /// @inheritdoc IERC7913SignatureVerifier
    /// @dev The 32-byte hash is the message, with an empty context.
    function verify(bytes calldata pk, bytes32 m, bytes calldata signature) external view returns (bytes4) {
        return _verify(pk, signature, abi.encodePacked(bytes2(0), m))
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }

    /// @dev slh_verify_internal (Alg. 20) on M' = `mPrime`.
    function _verify(bytes calldata pk, bytes calldata signature, bytes memory mPrime) private view returns (bool ok) {
        if (pk.length != 32 || signature.length != SIG_BYTES) return false;

        // H_msg (11.2.1): MGF1-SHA-256(R || PK.seed || SHA-256(R || PK.seed || PK.root || M'), 30),
        // one MGF1 block (counter 0); the digest is the top 30 bytes of D
        bytes32 D = sha256(
            abi.encodePacked(
                signature[0:16], pk[0:16], sha256(abi.encodePacked(signature[0:16], pk, mPrime)), uint32(0)
            )
        );

        assembly ("memory-safe") {
            // Every F, H and T_l is Trunc_16(SHA-256(PK.seed || 0^48 || ADRSc || M)).
            // buf holds that input: [0, 64) the seed block, written once;
            // [64, 86) the 22-byte compressed address; the message from 86.
            // tmp collects the FORS roots / WOTS chain ends before they are hashed.
            let buf := mload(0x40)
            let tmp := add(buf, 0x2c0)
            mstore(0x40, add(buf, 0x540))
            let key := calldataload(pk.offset)
            mstore(buf, and(key, not(0xffffffffffffffffffffffffffffffff)))
            mstore(add(buf, 32), 0)
            let root := and(key, 0xffffffffffffffffffffffffffffffff)

            // ADRSc as a 176-bit value: layer (8) | tree (64) | type (8) | three
            // 32-bit words. Stored at buf + 54, its ten zero top bytes fall on the
            // zero tail of the seed block.
            function th(b, adrs, len) -> r {
                mstore(add(b, 54), adrs)
                if iszero(staticcall(gas(), 2, b, len, 0, 32)) { revert(0, 0) }
                r := shr(128, mload(0))
            }

            // md = the first 21 bytes (14 indices of 12 bits), then 7 bytes for the
            // tree index (mod 2^54) and 2 bytes for the leaf index (mod 2^9)
            let tree := and(shr(32, D), 0x3fffffffffffff)
            let leaf := and(shr(16, D), 0x1ff)
            let p := add(signature.offset, 16)
            let node

            // fors_pkFromSig (Alg. 17). Address: type 3 (FORS_TREE), key pair =
            // leaf, tree height, tree index.
            {
                let base := or(or(shl(104, tree), shl(96, 3)), shl(64, leaf))
                for { let i := 0 } lt(i, 14) { i := add(i, 1) } {
                    let idx := and(shr(sub(244, mul(12, i)), D), 0xfff)
                    let ti := add(shl(12, i), idx)
                    mstore(add(buf, 86), calldataload(p))
                    node := th(buf, or(base, ti), 102)
                    p := add(p, 16)
                    // a 32-byte store also covers the 16 bytes after its value,
                    // so the left half of the pair is always written first
                    for { let j := 0 } lt(j, 12) { j := add(j, 1) } {
                        ti := shr(1, ti)
                        switch and(shr(j, idx), 1)
                        case 0 {
                            mstore(add(buf, 86), shl(128, node))
                            mstore(add(buf, 102), calldataload(p))
                        }
                        default {
                            mstore(add(buf, 86), calldataload(p))
                            mstore(add(buf, 102), shl(128, node))
                        }
                        node := th(buf, or(base, or(shl(32, add(j, 1)), ti)), 118)
                        p := add(p, 16)
                    }
                    mstore(add(tmp, shl(4, i)), shl(128, node))
                }
                // T_k over the 14 roots, type 4 (FORS_ROOTS), key pair = leaf
                mcopy(add(buf, 86), tmp, 224)
                node := th(buf, or(or(shl(104, tree), shl(96, 4)), shl(64, leaf)), 310)
            }

            // ht_verify (Alg. 13): seven XMSS layers, each a WOTS+ signature of the
            // node below and a 9-level authentication path
            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                let lt_ := or(shl(168, layer), shl(104, tree))

                // wots_pkFromSig (Alg. 8): 32 message digits of 4 bits and 3
                // checksum digits; digit v is chained 15 - v more times.
                // Address: type 0 (WOTS_HASH), key pair = leaf, chain, hash.
                let base := or(lt_, shl(64, leaf))
                let csum := 0
                for { let i := 0 } lt(i, 35) { i := add(i, 1) } {
                    let v
                    switch lt(i, 32)
                    case 1 {
                        v := and(shr(sub(124, shl(2, i)), node), 0xf)
                        csum := add(csum, sub(15, v))
                    }
                    default { v := and(shr(shl(2, sub(34, i)), csum), 0xf) }
                    // the chain runs in place: each digest is written back over the
                    // message (its 16 extra bytes land past the 102 hashed ones)
                    mstore(add(buf, 86), calldataload(p))
                    p := add(p, 16)
                    let a := or(base, shl(32, i))
                    for {} lt(v, 15) { v := add(v, 1) } {
                        mstore(add(buf, 54), or(a, v))
                        if iszero(staticcall(gas(), 2, buf, 102, add(buf, 86), 32)) { revert(0, 0) }
                    }
                    mcopy(add(tmp, shl(4, i)), add(buf, 86), 16)
                }
                // T_len over the 35 chain ends, type 1 (WOTS_PK), key pair = leaf
                mcopy(add(buf, 86), tmp, 560)
                node := th(buf, or(or(lt_, shl(96, 1)), shl(64, leaf)), 646)

                // xmss_pkFromSig (Alg. 11), type 2 (TREE): tree height, tree index
                base := or(lt_, shl(96, 2))
                let ti := leaf
                for { let j := 0 } lt(j, 9) { j := add(j, 1) } {
                    ti := shr(1, ti)
                    switch and(shr(j, leaf), 1)
                    case 0 {
                        mstore(add(buf, 86), shl(128, node))
                        mstore(add(buf, 102), calldataload(p))
                    }
                    default {
                        mstore(add(buf, 86), calldataload(p))
                        mstore(add(buf, 102), shl(128, node))
                    }
                    node := th(buf, or(base, or(shl(32, add(j, 1)), ti)), 118)
                    p := add(p, 16)
                }
                leaf := and(tree, 0x1ff)
                tree := shr(9, tree)
            }
            ok := eq(node, root)
        }
    }
}
