// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Base} from "../Base.sol";
import {PQSigner} from "../../src/examples/PQSigner.sol";
import {IPQVerifier} from "../../src/interfaces/IPQVerifier.sol";

/// The same account code with each of the three schemes: only the verifier
/// address and the public key differ.
contract PQSignerTest is Base {
    function _check(IPQVerifier verifier, string memory file) internal {
        string memory json = vm.readFile(file);
        bytes memory pk = vm.parseJsonBytes(json, ".vectors[0].pk");
        bytes32 hash = bytes32(vm.parseJsonBytes(json, ".vectors[0].m"));
        bytes memory sig = vm.parseJsonBytes(json, ".vectors[0].sig");

        PQSigner signer = new PQSigner(verifier, pk);
        assertEq(signer.isValidSignature(hash, sig), bytes4(0x1626ba7e));
        assertEq(signer.isValidSignature(~hash, sig), bytes4(0xffffffff));
        sig[sig.length / 2] ^= 0x01;
        assertEq(signer.isValidSignature(hash, sig), bytes4(0xffffffff));
    }

    function test_falcon512() public {
        _check(d.falcon512, "test/falcon/vectors/falcon512_noble.json");
    }

    function test_mldsa44() public {
        _check(d.mldsa44, "test/mldsa/vectors/mldsa44.json");
    }

    function test_slhdsa_sha2_128s() public {
        _check(d.slhdsaSha2128s, "test/slhdsa/vectors/slhdsa_sha2_128s.json");
    }
}
