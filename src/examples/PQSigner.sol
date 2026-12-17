// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {IPQVerifier, IERC7913SignatureVerifier} from "../interfaces/IPQVerifier.sol";

/// @notice Example: an ERC-1271 signer controlled by one post-quantum key. The
///         scheme is whichever verifier it is given; nothing else changes.
/// @dev    Minimal on purpose. `hash` goes to the verifier as it is, so it must
///         already commit to the chain and to this contract (an EIP-712 digest
///         whose domain names this account, an ERC-4337 userOpHash, ...).
///         Otherwise a signature is also valid for another signer with the same
///         key, or on another chain.
contract PQSigner {
    IPQVerifier public immutable verifier;
    bytes public key;

    constructor(IPQVerifier verifier_, bytes memory publicKey) {
        verifier = verifier_;
        key = verifier_.register(publicKey);
    }

    function isValidSignature(bytes32 hash, bytes calldata signature) external view returns (bytes4) {
        return verifier.verify(key, hash, signature) == IERC7913SignatureVerifier.verify.selector
            ? bytes4(0x1626ba7e)
            : bytes4(0xffffffff);
    }
}
