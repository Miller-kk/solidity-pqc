// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {ZKNOX_falcon8} from "../src/falcon/ZKNOX_falcon8.sol";
import {Falcon512Verifier} from "../src/falcon/Falcon512Verifier.sol";
import {ZKNOX_dilithium} from "../src/mldsa/ZKNOX_dilithium.sol";
import {MLDSA44Verifier} from "../src/mldsa/MLDSA44Verifier.sol";
import {SLHDSASHA2128sVerifier} from "../src/slhdsa/SLHDSASHA2128sVerifier.sol";

/// @notice Deploys the three verifiers and what they depend on.
library PQDeploy {
    struct Deployment {
        Falcon512Verifier falcon512;
        MLDSA44Verifier mldsa44;
        SLHDSASHA2128sVerifier slhdsaSha2128s;
        address falconKeccak;
        address mldsaKeccak;
    }

    /// @param falconKeccakRuntime the bytes of helpers/f1600_zknox.hex
    /// @param mldsaKeccakRuntime the bytes of helpers/f1600_170.hex
    function deploy(bytes memory falconKeccakRuntime, bytes memory mldsaKeccakRuntime)
        internal
        returns (Deployment memory d)
    {
        d.falconKeccak = runtime(falconKeccakRuntime);
        d.mldsaKeccak = runtime(mldsaKeccakRuntime);
        // each constructor checks the code hash of the helper it is given
        d.falcon512 = new Falcon512Verifier(new ZKNOX_falcon8(d.falconKeccak));
        d.mldsa44 = new MLDSA44Verifier(new ZKNOX_dilithium(d.mldsaKeccak));
        d.slhdsaSha2128s = new SLHDSASHA2128sVerifier();
    }

    /// @dev deploys a contract whose code is exactly `code` (PUSH2 len, DUP1,
    ///      PUSH2 11, PUSH0, CODECOPY, PUSH0, RETURN, then the code)
    function runtime(bytes memory code) internal returns (address a) {
        bytes memory init = abi.encodePacked(hex"61", uint16(code.length), hex"8061000b5f395ff3", code);
        assembly ("memory-safe") {
            a := create(0, add(init, 32), mload(init))
        }
        require(a != address(0), "PQDeploy: helper deployment failed");
    }
}
