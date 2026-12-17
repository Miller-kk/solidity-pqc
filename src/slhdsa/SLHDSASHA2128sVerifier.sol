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
            // [64, 86) the 22-byte compressed address (at ap); the message from
            // mp = buf + 86. tmp collects the FORS roots / WOTS chain ends.
            let buf := mload(0x40)
            let tmp := add(buf, 0x2c0)
            mstore(0x40, add(buf, 0x540))
            let root
            {
                let key := calldataload(pk.offset)
                mstore(buf, and(key, not(0xffffffffffffffffffffffffffffffff)))
                mstore(add(buf, 32), 0)
                root := and(key, 0xffffffffffffffffffffffffffffffff)
            }
            // ADRSc as a 176-bit value: layer (8) | tree (64) | type (8) | three
            // 32-bit words. Stored at ap, its ten zero top bytes fall on the zero
            // tail of the seed block.
            let ap := add(buf, 54)
            let mp := add(buf, 86)
            // The precompile only fails when out of gas. Its successes are
            // collected here and checked once, at the end.
            let good := 1

            // Climbs `height` levels of a Merkle tree (Alg. 17, Alg. 11). The
            // node is at mp + 16 * (idx & 1); each level copies the 16-byte
            // authentication node from p beside it (calldatacopy writes exactly
            // 16 bytes, so the order does not matter) and the precompile writes
            // the parent straight where the next level wants it. Both trees end
            // with idx = 0, so the root is left at mp.
            function climb(b, a, m, adrs, ti, idx, height, p) -> q, done {
                done := 1
                for { let j := 1 } iszero(gt(j, height)) { j := add(j, 1) } {
                    calldatacopy(sub(add(m, 16), shl(4, and(idx, 1))), p, 16)
                    p := add(p, 16)
                    idx := shr(1, idx)
                    ti := shr(1, ti)
                    mstore(a, or(adrs, or(shl(32, j), ti)))
                    done := and(done, staticcall(gas(), 2, b, 118, add(m, shl(4, and(idx, 1))), 32))
                }
                q := p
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
                    // the leaf F(sk), written where the first level wants it
                    mstore(mp, calldataload(p))
                    mstore(ap, or(base, ti))
                    good := and(good, staticcall(gas(), 2, buf, 102, add(mp, shl(4, and(idx, 1))), 32))
                    let done
                    p, done := climb(buf, ap, mp, base, ti, idx, 12, add(p, 16))
                    good := and(good, done)
                    // a 32-byte store: its 16 extra bytes are overwritten next
                    mstore(add(tmp, shl(4, i)), mload(mp))
                }
                // T_k over the 14 roots, type 4 (FORS_ROOTS), key pair = leaf
                mcopy(mp, tmp, 224)
                mstore(ap, or(or(shl(104, tree), shl(96, 4)), shl(64, leaf)))
                good := and(good, staticcall(gas(), 2, buf, 310, 0, 32))
                node := shr(128, mload(0))
            }

            // ht_verify (Alg. 13): seven XMSS layers, each a WOTS+ signature of the
            // node below and a 9-level authentication path
            for { let layer := 0 } lt(layer, 7) { layer := add(layer, 1) } {
                let lt_ := or(shl(168, layer), shl(104, tree))

                // wots_pkFromSig (Alg. 8): 32 message digits of 4 bits and 3
                // checksum digits; digit v is chained 15 - v more times.
                // Address: type 0 (WOTS_HASH), key pair = leaf, chain, hash.
                let base := or(lt_, shl(64, leaf))
                // The 35 digits as one stream, read from the top: the 32 nibbles
                // of node, then the checksum sum(15 - v) = 480 - sum(v) as three
                // (12 bits, toByte(csum << 4, 2) read as nibbles). The nibble sum
                // is taken in parallel: bytes, then 16-bit lanes, then one
                // multiply adds the eight lanes into the top one.
                let m
                {
                    let x := add(
                        and(node, 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f),
                        and(shr(4, node), 0x0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f)
                    )
                    x := add(and(x, 0x00ff00ff00ff00ff00ff00ff00ff00ff), and(shr(8, x), 0x00ff00ff00ff00ff00ff00ff00ff00ff))
                    x := and(shr(112, mul(x, 0x00010001000100010001000100010001)), 0xffff)
                    m := or(shl(128, node), shl(116, sub(480, x)))
                }
                for { let i := 0 } lt(i, 35) { i := add(i, 1) } {
                    let v := shr(252, m)
                    m := shl(4, m)
                    // the chain runs in place: each digest is written back over the
                    // message (its 16 extra bytes land past the 102 hashed ones)
                    mstore(mp, calldataload(p))
                    p := add(p, 16)
                    // four steps per iteration, then two, then one
                    let a := or(base, shl(32, i))
                    for {} lt(v, 12) { v := add(v, 4) } {
                        mstore(ap, or(a, v))
                        good := and(good, staticcall(gas(), 2, buf, 102, mp, 32))
                        mstore(ap, or(a, add(v, 1)))
                        good := and(good, staticcall(gas(), 2, buf, 102, mp, 32))
                        mstore(ap, or(a, add(v, 2)))
                        good := and(good, staticcall(gas(), 2, buf, 102, mp, 32))
                        mstore(ap, or(a, add(v, 3)))
                        good := and(good, staticcall(gas(), 2, buf, 102, mp, 32))
                    }
                    if lt(v, 14) {
                        mstore(ap, or(a, v))
                        good := and(good, staticcall(gas(), 2, buf, 102, mp, 32))
                        mstore(ap, or(a, add(v, 1)))
                        good := and(good, staticcall(gas(), 2, buf, 102, mp, 32))
                        v := add(v, 2)
                    }
                    if lt(v, 15) {
                        mstore(ap, or(a, v))
                        good := and(good, staticcall(gas(), 2, buf, 102, mp, 32))
                    }
                    mcopy(add(tmp, shl(4, i)), mp, 16)
                }
                // T_len over the 35 chain ends, type 1 (WOTS_PK), key pair = leaf,
                // written where the first tree level wants it
                mcopy(mp, tmp, 560)
                mstore(ap, or(or(lt_, shl(96, 1)), shl(64, leaf)))
                good := and(good, staticcall(gas(), 2, buf, 646, add(mp, shl(4, and(leaf, 1))), 32))

                // xmss_pkFromSig (Alg. 11), type 2 (TREE): tree height, tree index
                let done
                p, done := climb(buf, ap, mp, or(lt_, shl(96, 2)), leaf, leaf, 9, p)
                good := and(good, done)
                node := shr(128, mload(mp))
                leaf := and(tree, 0x1ff)
                tree := shr(9, tree)
            }
            if iszero(good) { revert(0, 0) }
            ok := eq(node, root)
        }
    }
}
