// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

/// @notice ERC-7913 signature verifier: `key` identifies the signer, the return
///         value is this function's selector (0x024ad318) for a valid signature
///         and 0xffffffff otherwise.
interface IERC7913SignatureVerifier {
    function verify(bytes calldata key, bytes32 hash, bytes calldata signature) external view returns (bytes4);
}

/// @notice What every verifier of this library offers: `register` turns a
///         public key in its standard encoding into the `key` that `verify`
///         takes, and `verify` is the ERC-7913 entry point.
/// @dev    None of the verifiers binds a chain id, a contract or a nonce: the
///         caller puts them in `hash`.
interface IPQVerifier is IERC7913SignatureVerifier {
    /// @param publicKey the public key in the encoding of its standard
    /// @return key the bytes an account stores and passes to `verify`
    function register(bytes calldata publicKey) external returns (bytes memory key);
}
