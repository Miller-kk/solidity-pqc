// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {SSTORE2} from "sstore2/SSTORE2.sol";
import {ZKNOX_dilithium} from "./ZKNOX_dilithium.sol";
import {KEY_BYTES, KEY_POLYS, POLY_BYTES} from "./ZKNOX_dilithium_core_packed.sol";
import {f1600Fast170} from "./ZKNOX_shake_fast.sol";
import {shake256AnyCompact} from "./ZKNOX_shake_compact.sol";
import {nttFwMont} from "./ZKNOX_NTT_dilithium_mont.sol";
import {compact, q} from "./ZKNOX_dilithium_utils.sol";
import {IPQVerifier, IERC7913SignatureVerifier} from "../interfaces/IPQVerifier.sol";

/// @notice ML-DSA-44 with the public key registered once and kept as contract
///         code, instead of 21,216 expanded-key bytes in the calldata of every
///         verification. The verifier itself is unchanged.
///
///         `register` takes the 1312-byte FIPS 204 public key and derives the
///         expanded key the verifier consumes on chain (ExpandA, NTT(t1 * 2^d),
///         tr), so a registered pointer always holds the expansion of a real
///         public key. The verifier never checks that: it accepts any blob of
///         the right shape, and a malformed one verifies forgeries.
/// @dev    `verify` only accepts the pointers `register` created (one storage
///         read per verification, about 0.3% of its cost).
contract MLDSA44Verifier is IPQVerifier {
    ZKNOX_dilithium public immutable verifier;
    address internal immutable f1600Helper;

    /// @notice true for the pointers `register` created
    mapping(address => bool) public registered;

    error BadPublicKeyLength();

    constructor(ZKNOX_dilithium verifier_) {
        verifier = verifier_;
        f1600Helper = verifier_.f1600Helper();
    }

    /// @notice Expands a FIPS 204 ML-DSA-44 public key (rho || t1, 1312 bytes)
    ///         and stores the result as code.
    /// @return key the 20-byte pointer to the stored key, to pass to `verify`
    function register(bytes calldata publicKey) external returns (bytes memory) {
        if (publicKey.length != 1312) revert BadPublicKeyLength();
        address helper = f1600Helper;
        bytes memory key = new bytes(KEY_BYTES);
        uint256 base;
        assembly ("memory-safe") {
            base := add(key, 32)
        }

        // A[r][s] = RejNTTPoly(rho || s || r) at polynomial 4r + s
        bytes32 rho = bytes32(publicKey[0:32]);
        for (uint256 f = 0; f < 16; f++) {
            uint256 dst = base + f * POLY_BYTES;
            assembly ("memory-safe") {
                mstore(dst, 32)
            }
            _rejNttPoly(rho, f & 3, f >> 2, dst + 32, helper);
        }

        // t1[i] at polynomial 16 + i, as NTT(t1[i] * 2^13)
        uint256[] memory t = new uint256[](256);
        for (uint256 i = 0; i < 4; i++) {
            assembly ("memory-safe") {
                // SimpleBitUnpack, 10 bits per coefficient: four coefficients in
                // five bytes, little-endian. t1 < 2^10, so t1 * 2^13 < q.
                let src := add(publicKey.offset, add(32, mul(i, 320)))
                let out := add(t, 32)
                for { let g := 0 } lt(g, 64) { g := add(g, 1) } {
                    let w := calldataload(add(src, mul(g, 5)))
                    let v := or(
                        or(byte(0, w), shl(8, byte(1, w))),
                        or(or(shl(16, byte(2, w)), shl(24, byte(3, w))), shl(32, byte(4, w)))
                    )
                    mstore(out, shl(13, and(v, 0x3ff)))
                    mstore(add(out, 32), shl(13, and(shr(10, v), 0x3ff)))
                    mstore(add(out, 64), shl(13, and(shr(20, v), 0x3ff)))
                    mstore(add(out, 96), shl(13, shr(30, v)))
                    out := add(out, 128)
                }
            }
            uint256[] memory packed = compact(nttFwMont(t));
            uint256 dst = base + (16 + i) * POLY_BYTES;
            assembly ("memory-safe") {
                mstore(dst, 32)
                mcopy(add(dst, 32), add(packed, 32), 1024)
            }
        }

        // tr = SHAKE256(pk, 64)
        bytes memory tr = shake256AnyCompact(publicKey, 64, helper);
        assembly ("memory-safe") {
            let dst := add(base, mul(KEY_POLYS, POLY_BYTES))
            mstore(dst, 64)
            mcopy(add(dst, 32), add(tr, 32), 64)
        }

        address pointer = SSTORE2.write(key);
        registered[pointer] = true;
        return abi.encodePacked(pointer);
    }

    /// @dev FIPS 204 Alg. 30: SHAKE128(rho || s || r), three bytes at a time, the
    ///      23-bit values below q kept until there are 256. Coefficient i goes to
    ///      field i mod 8 of word i / 8 at `dst` (the verifier's packed layout).
    function _rejNttPoly(bytes32 rho, uint256 s, uint256 r, uint256 dst, address helper) private view {
        uint256[25] memory st;
        assembly ("memory-safe") {
            // lanes are little-endian: lane j of the seed is its bytes 8j..8j+7 reversed
            function bswap64(x) -> y {
                y := or(shl(8, and(x, 0x00ff00ff00ff00ff)), and(shr(8, x), 0x00ff00ff00ff00ff))
                y := or(shl(16, and(y, 0x0000ffff0000ffff)), and(shr(16, y), 0x0000ffff0000ffff))
                y := or(shl(32, and(y, 0xffffffff)), shr(32, y))
            }
            for { let j := 0 } lt(j, 4) { j := add(j, 1) } {
                mstore(add(st, shl(5, j)), bswap64(and(shr(sub(192, shl(6, j)), rho), 0xffffffffffffffff)))
            }
            // bytes 32, 33 = s, r; SHAKE padding 0x1f at byte 34, 0x80 at byte 167 (rate 168)
            mstore(add(st, 0x80), or(or(s, shl(8, r)), shl(16, 0x1f)))
            mstore(add(st, 0x280), shl(63, 1))
        }
        uint256 n;
        uint256 word;
        while (n < 256) {
            f1600Fast170(st, helper);
            assembly ("memory-safe") {
                // 21 lanes = 168 bytes = 56 candidates. Three lanes are 192 bits,
                // exactly eight candidates, so the block is read as seven groups
                // with nothing carried between them. Kept coefficients collect in
                // `word`, which is stored once it holds eight.
                //
                // A candidate is rejected with probability 1 - q/2^23 < 0.1%, so a
                // group is first taken whole: its eight candidates spread into the
                // eight 32-bit fields of one word (the output layout), all checked
                // below q at once (field + 2^23 - q carries into bit 23 iff the
                // field is >= q), and written with one store, shifted across the
                // word boundary when n is not a multiple of 8. A group with a
                // rejected candidate, or too close to 256, goes one by one.
                for { let g := 0 } and(lt(g, 7), lt(n, 256)) { g := add(g, 1) } {
                    let b := add(st, mul(g, 96))
                    let w := or(or(mload(b), shl(64, mload(add(b, 32)))), shl(128, mload(add(b, 64))))
                    let f := or(
                        or(
                            or(and(w, 0x7fffff), shl(32, and(shr(24, w), 0x7fffff))),
                            or(shl(64, and(shr(48, w), 0x7fffff)), shl(96, and(shr(72, w), 0x7fffff)))
                        ),
                        or(
                            or(shl(128, and(shr(96, w), 0x7fffff)), shl(160, and(shr(120, w), 0x7fffff))),
                            or(shl(192, and(shr(144, w), 0x7fffff)), shl(224, and(shr(168, w), 0x7fffff)))
                        )
                    )
                    if and(
                        iszero(
                            and(
                                add(f, 0x00001fff00001fff00001fff00001fff00001fff00001fff00001fff00001fff),
                                0x0080000000800000008000000080000000800000008000000080000000800000
                            )
                        ),
                        lt(n, 249)
                    ) {
                        let sh := shl(5, and(n, 7))
                        mstore(add(dst, shl(5, shr(3, n))), or(word, shl(sh, f)))
                        word := shr(sub(256, sh), f)
                        n := add(n, 8)
                        continue
                    }
                    for { let k := 0 } lt(k, 192) { k := add(k, 24) } {
                        let c := and(shr(k, w), 0x7fffff)
                        if and(lt(c, q), lt(n, 256)) {
                            word := or(word, shl(shl(5, and(n, 7)), c))
                            n := add(n, 1)
                            if iszero(and(n, 7)) {
                                mstore(add(dst, shl(5, sub(shr(3, n), 1))), word)
                                word := 0
                            }
                        }
                    }
                }
            }
        }
    }

    /// @dev the pointer behind `key`, or zero if `register` did not create it
    function _pointer(bytes calldata key) private view returns (address pointer) {
        if (key.length != 20) return address(0);
        pointer = address(bytes20(key));
        if (!registered[pointer]) return address(0);
    }

    /// @dev Both entry points build the verifier's calldata in one pass: the key
    ///      goes from the pointer's code (after SSTORE2's STOP byte) straight to
    ///      its place in the call, with no intermediate `bytes` and no ABI
    ///      re-encoding. They leave through return/revert inside the assembly
    ///      block, so the memory above the free pointer is never handed back.
    ///
    /// @notice Verifies a signature of a message of any length with a context
    ///         string (FIPS 204 ML-DSA.Verify).
    function verifyMessage(bytes calldata key, bytes calldata m, bytes calldata signature, bytes calldata ctx)
        external
        view
        returns (bool)
    {
        address pointer = _pointer(key);
        if (pointer == address(0)) return false;
        address v = address(verifier);
        bytes4 selector = bytes4(keccak256("verify(bytes,bytes,bytes,bytes)"));
        assembly {
            // writes a `bytes` argument at args + o, returns the offset after it
            function put(args, o, src, len) -> next {
                let dst := add(args, o)
                mstore(dst, len)
                mstore(add(add(dst, 0x20), and(len, not(31))), 0) // padding of the last word
                calldatacopy(add(dst, 0x20), src, len)
                next := add(add(o, 0x20), and(add(len, 31), not(31)))
            }
            let p := mload(0x40)
            mstore(p, selector)
            let args := add(p, 4)
            // pk: head word 0, length and data at 0x80 (21,216 bytes = 663 words)
            mstore(args, 0x80)
            mstore(add(args, 0x80), 21216)
            extcodecopy(pointer, add(args, 0xa0), 1, 21216)
            let o := add(0xa0, 21216)
            mstore(add(args, 0x20), o)
            o := put(args, o, m.offset, m.length)
            mstore(add(args, 0x40), o)
            o := put(args, o, signature.offset, signature.length)
            mstore(add(args, 0x60), o)
            o := put(args, o, ctx.offset, ctx.length)
            if iszero(staticcall(gas(), v, p, add(o, 4), 0, 0x20)) {
                returndatacopy(p, 0, returndatasize())
                revert(p, returndatasize())
            }
            if iszero(eq(returndatasize(), 0x20)) { revert(0, 0) }
            return(0, 0x20)
        }
    }

    /// @inheritdoc IERC7913SignatureVerifier
    /// @dev The 32-byte hash is the message, with an empty context.
    function verify(bytes calldata key, bytes32 m, bytes calldata signature) external view returns (bytes4) {
        address pointer = _pointer(key);
        if (pointer == address(0)) return 0xffffffff;
        address v = address(verifier);
        bytes4 selector = bytes4(keccak256("verify(bytes,bytes32,bytes)"));
        assembly {
            let p := mload(0x40)
            mstore(p, selector)
            let args := add(p, 4)
            mstore(args, 0x60)
            mstore(add(args, 0x20), m)
            mstore(add(args, 0x60), 21216)
            extcodecopy(pointer, add(args, 0x80), 1, 21216)
            let o := add(0x80, 21216)
            mstore(add(args, 0x40), o)
            let dst := add(args, o)
            mstore(dst, signature.length)
            mstore(add(add(dst, 0x20), and(signature.length, not(31))), 0)
            calldatacopy(add(dst, 0x20), signature.offset, signature.length)
            o := add(add(o, 0x20), and(add(signature.length, 31), not(31)))
            if iszero(staticcall(gas(), v, p, add(o, 4), 0, 0x20)) {
                returndatacopy(p, 0, returndatasize())
                revert(p, returndatasize())
            }
            if iszero(eq(returndatasize(), 0x20)) { revert(0, 0) }
            return(0, 0x20)
        }
    }
}
