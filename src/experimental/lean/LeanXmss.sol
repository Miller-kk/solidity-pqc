// SPDX-License-Identifier: MIT OR Apache-2.0
// leanXMSS: 159 bits (hash values of 20 bytes), tree height 32;
// WOTS+C 80 chains of length 4, target sum 160.
pragma solidity ^0.8.20;

import {ILeanXmss} from "./ILeanXmss.sol";

/// @title LeanXmss
/// @notice Constants and codehash validation helpers for the canonical leanXMSS verifier runtime.
/// @dev Validate a deployed verifier address once at deployment via `requireValidVerifier` so
///      `extcodehash` is pinned to `RUNTIME_CODEHASH`, then call `verifier.verify(pk, message, sig)`
///      directly on the returned `ILeanXmss` handle. Deployed bytecode (`evm/bytecode/leanxmss.hex`,
///      assembled from `evm/asm/main.eas` with geas v0.3.3) uses PUSH0 (EIP-3855, Shanghai+).
library LeanXmss {
    /// @notice Exact byte length of a leanXMSS public key: P (20) || root (20).
    uint256 internal constant PUBLIC_KEY_BYTES = 40;

    /// @notice Exact byte length of a leanXMSS message.
    uint256 internal constant MESSAGE_BYTES = 40;

    /// @notice Exact byte length of a leanXMSS signature: leaf index (4, big-endian) || R (20) ||
    ///         80 chain values (1600) || 32 siblings (640).
    uint256 internal constant SIGNATURE_BYTES = 2264;

    /// @notice Keccak-256 codehash of `evm/bytecode/leanxmss.hex`.
    bytes32 internal constant RUNTIME_CODEHASH = 0xd3ac6a26159bcd73f8cca31bc226f7d03d16c3ade23630c7f7f2073e1a85a560;

    /// @notice Thrown when a verifier address does not hold the exact expected runtime bytecode.
    error InvalidVerifierCodehash(address verifier, bytes32 actual, bytes32 expected);

    /// @notice Returns true iff `verifier` holds the exact pinned verifier runtime bytecode.
    function isValidVerifier(address verifier) internal view returns (bool) {
        return verifier.codehash == RUNTIME_CODEHASH;
    }

    /// @notice Validates that `verifier` holds the exact pinned runtime and returns it typed as `ILeanXmss`.
    function requireValidVerifier(address verifier) internal view returns (ILeanXmss) {
        bytes32 actual = verifier.codehash;
        if (actual != RUNTIME_CODEHASH) {
            revert InvalidVerifierCodehash(verifier, actual, RUNTIME_CODEHASH);
        }
        return ILeanXmss(verifier);
    }
}
