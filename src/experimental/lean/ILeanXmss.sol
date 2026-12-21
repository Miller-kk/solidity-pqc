// SPDX-License-Identifier: MIT OR Apache-2.0
// leanXMSS: 159 bits (hash values of 20 bytes), tree height 32;
// WOTS+C 80 chains of length 4, target sum 160.
pragma solidity ^0.8.20;

/// @title ILeanXmss
/// @notice Interface of the standalone leanXMSS verifier runtime (`evm/bytecode/leanxmss.hex`).
/// @dev `pk` is the 40-byte public key `P || root`; `message` is 40 bytes; `sig` is 2264 bytes
///      (starting with the 4-byte big-endian leaf index). Off-sum codewords or root mismatches
///      return `false`. Calls must use canonical `abi.encodeCall` encoding (exact `2,596` bytes,
///      offsets `0x60 / 0xc0 / 0x120`, lengths `40 / 40 / 2,264`, zero ABI padding); wrong argument
///      lengths, malformed calldata, non-zero `callvalue`, non-canonical offsets, dirty ABI padding,
///      truncated tail padding, or trailing bytes revert
///      (see `evm/README.md`). Although the reference signer is deterministic, multiple distinct
///      signatures can verify for the same `(pk, message)`; callers needing replay protection must
///      bind and consume a domain-separated nonce or action ID inside `message`.
interface ILeanXmss {
    function verify(
        bytes calldata pk,
        bytes calldata message,
        bytes calldata sig
    ) external pure returns (bool);
}
