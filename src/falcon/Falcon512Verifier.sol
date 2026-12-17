// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {SSTORE2} from "sstore2/SSTORE2.sol";
import {ZKNOX_falcon8} from "./ZKNOX_falcon8.sol";
import {IPQVerifier, IERC7913SignatureVerifier} from "../interfaces/IPQVerifier.sol";

/// @notice Falcon-512 with standard encodings: the 897-byte public key and the
///         compressed signature (0x39 || 40-byte nonce || compressed s2, padded
///         to 666 bytes or not) that Falcon implementations produce. The
///         verification itself is ZKNOX_falcon8, called unchanged; this
///         contract decodes its inputs.
///
///         Decoding a compressed signature costs about 150k gas. A signature of
///         exactly 1064 bytes is taken as already decoded (the nonce, then s2 as
///         32 words of sixteen 16-bit coefficients mod q, field 0 lowest):
///         js/falcon512.mjs converts one into the other off chain.
/// @dev    `register` decodes the public key, brings it to the form the kernel
///         takes and stores it as code. `verify` only accepts keys it created.
contract Falcon512Verifier is IPQVerifier {
    ZKNOX_falcon8 public immutable core;

    /// @notice true for the key pointers `register` created
    mapping(address => bool) public registered;

    error BadPublicKey();

    constructor(ZKNOX_falcon8 core_) {
        core = core_;
    }

    /// @param publicKey 0x09 || 512 coefficients of 14 bits, 897 bytes
    /// @return key the 20-byte pointer to the stored key
    function register(bytes calldata publicKey) external returns (bytes memory key) {
        if (publicKey.length != 897 || publicKey[0] != 0x09) revert BadPublicKey();
        uint256[] memory a = new uint256[](512);
        bytes memory blob = new bytes(1024);
        bool bad;
        assembly ("memory-safe") {
            let A := add(a, 32)
            // h: 14 bits per coefficient, most significant bit first
            let src := add(publicKey.offset, 1)
            for { let i := 0 } lt(i, 512) { i := add(i, 1) } {
                let bit := mul(14, i)
                let c := and(shr(sub(242, and(bit, 7)), calldataload(add(src, shr(3, bit)))), 0x3fff)
                bad := or(bad, iszero(lt(c, 12289)))
                mstore(add(A, shl(5, i)), c)
            }

            // The kernel takes h after the first six layers of the NTT (its
            // residues modulo the 64 polynomials X^8 - zeta), computed here with
            // plain modular arithmetic: the twiddle of butterfly group m + i is
            // psi^bitrev9(m + i), psi = 49 a primitive 1024-th root of unity mod q.
            function twiddle(k) -> r {
                let e := 0
                for { let i := 0 } lt(i, 9) { i := add(i, 1) } { e := or(shl(1, e), and(shr(i, k), 1)) }
                r := 1
                for { let b := 49 } e { e := shr(1, e) } {
                    if and(e, 1) { r := mulmod(r, b, 12289) }
                    b := mulmod(b, b, 12289)
                }
            }
            let t := 512
            for { let m := 1 } lt(m, 64) { m := shl(1, m) } {
                t := shr(1, t)
                for { let i := 0 } lt(i, m) { i := add(i, 1) } {
                    let z := twiddle(add(m, i))
                    let j := mul(shl(1, i), t)
                    for { let e := add(j, t) } lt(j, e) { j := add(j, 1) } {
                        let pu := add(A, shl(5, j))
                        let pv := add(pu, shl(5, t))
                        let u := mload(pu)
                        let v := mulmod(mload(pv), z, 12289)
                        mstore(pu, addmod(u, v, 12289))
                        mstore(pv, addmod(u, sub(12289, v), 12289))
                    }
                }
            }

            // word u holds residues 2u and 2u + 1 interleaved: 16-bit field
            // 2j + s is coefficient j of residue 2u + s
            for { let u := 0 } lt(u, 32) { u := add(u, 1) } {
                let w := 0
                for { let f := 0 } lt(f, 16) { f := add(f, 1) } {
                    let idx := add(shl(3, add(shl(1, u), and(f, 1))), shr(1, f))
                    w := or(w, shl(shl(4, f), mload(add(A, shl(5, idx)))))
                }
                mstore(add(add(blob, 32), shl(5, u)), w)
            }
        }
        if (bad) revert BadPublicKey();
        address pointer = SSTORE2.write(blob);
        registered[pointer] = true;
        key = abi.encodePacked(pointer);
    }

    /// @inheritdoc IERC7913SignatureVerifier
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return _verify(key, abi.encodePacked(hash), signature)
            ? IERC7913SignatureVerifier.verify.selector
            : bytes4(0xffffffff);
    }

    /// @notice Verifies a signature of a message of any length.
    function verifyMessage(bytes calldata key, bytes calldata message, bytes calldata signature)
        external
        view
        returns (bool)
    {
        return _verify(key, message, signature);
    }

    function _verify(bytes calldata key, bytes memory message, bytes calldata signature) private view returns (bool) {
        if (key.length != 20) return false;
        address pointer = address(bytes20(key));
        if (!registered[pointer]) return false;
        uint256[] memory ntth = new uint256[](32);
        assembly ("memory-safe") {
            // a registered pointer holds a STOP byte and the 1024-byte key
            extcodecopy(pointer, add(ntth, 32), 1, 1024)
        }

        if (signature.length == 1064) {
            // decoded form; the kernel refuses coefficients that are not below q
            uint256[] memory words = new uint256[](32);
            assembly ("memory-safe") {
                calldatacopy(add(words, 32), add(signature.offset, 40), 1024)
            }
            return core.verify(message, signature[0:40], words, ntth);
        }
        if (signature.length < 42 || signature.length > 666 || signature[0] != 0x39) return false;
        (bool ok, uint256[] memory s2) = _decompress(signature[41:], signature.length == 666);
        if (!ok) return false;
        return core.verify(message, signature[1:41], s2, ntth);
    }

    /// @dev Falcon's compressed encoding of s2 (specification 3.11.2): per
    ///      coefficient a sign bit, the seven low bits, then the high bits in
    ///      unary (that many zeros and a one). Refused: an absolute value above
    ///      2047, "minus zero", a truncated encoding, and anything but zeros
    ///      after the last coefficient; the encoding must end with `comp` unless
    ///      `padded`. Output: 32 words, coefficient 16c + i mod q in 16-bit
    ///      field i of word c.
    function _decompress(bytes calldata comp, bool padded) private pure returns (bool ok, uint256[] memory s2) {
        s2 = new uint256[](32);
        assembly ("memory-safe") {
            let base := comp.offset
            let total := shl(3, comp.length)
            let pos := 0
            let bad := 0
            // one output word (16 coefficients) per iteration; the bit window w is
            // loaded once per 8 coefficients: they take at most 8 * 24 = 192 of the
            // 249 bits a load at any bit offset provides. Reads past the end are
            // zeros, which run the unary part over its limit and set `bad`.
            for { let c := 0 } lt(c, 32) { c := add(c, 1) } {
                let acc := 0
                for { let i := 0 } lt(i, 16) {} {
                    let w := shl(and(pos, 7), calldataload(add(base, shr(3, pos))))
                    for { let e := add(i, 8) } lt(i, e) { i := add(i, 1) } {
                        // 9 bits and the unary zeros: n bits in all
                        let n := 9
                        for { let x := shl(8, w) } iszero(shr(255, x)) { x := shl(1, x) } {
                            n := add(n, 1)
                            if gt(n, 24) { break }
                        }
                        let v := or(shl(7, sub(n, 9)), and(shr(248, w), 0x7f))
                        // sign bit set: q - v, and v = 0 ("minus zero") is refused
                        let neg := shr(255, w)
                        bad := or(bad, or(gt(n, 24), and(neg, iszero(v))))
                        acc := or(acc, shl(shl(4, i), add(v, mul(neg, sub(12289, shl(1, v))))))
                        w := shl(n, w)
                        pos := add(pos, n)
                    }
                }
                mstore(add(add(s2, 32), shl(5, c)), acc)
            }
            ok := iszero(or(bad, gt(pos, total)))
            if ok {
                // the rest must be zero bits, and only a padded signature has
                // whole bytes left
                let used := shr(3, add(pos, 7))
                if iszero(or(padded, eq(used, comp.length))) { ok := 0 }
                for { let b := shr(3, pos) } lt(b, comp.length) { b := add(b, 1) } {
                    let x := byte(0, calldataload(add(base, b)))
                    if eq(b, shr(3, pos)) { x := and(x, shr(and(pos, 7), 0xff)) }
                    if x { ok := 0 }
                }
            }
        }
    }
}
