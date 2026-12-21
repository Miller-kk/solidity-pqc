// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {PQDeploy} from "../../script/PQDeploy.sol";
import {ILeanSphincs} from "../../src/experimental/lean/ILeanSphincs.sol";
import {LeanSphincs} from "../../src/experimental/lean/LeanSphincs.sol";
import {ILeanXmss} from "../../src/experimental/lean/ILeanXmss.sol";
import {LeanXmss} from "../../src/experimental/lean/LeanXmss.sol";

/// The upstream verifiers of ethereum/lean-sphincs and ethereum/lean-xmss, deployed from
/// helpers/ and called with their own interface: verify(pk, 40-byte message, sig) -> bool.
/// Vectors: python_key0_1 of each upstream test suite.
contract LeanTest is Test {
    ILeanSphincs sphincs;
    ILeanXmss xmss;

    struct Vector {
        bytes pk;
        bytes message;
        bytes sig;
    }

    function setUp() public {
        sphincs = LeanSphincs.requireValidVerifier(_runtime("helpers/leansphincs.hex"));
        xmss = LeanXmss.requireValidVerifier(_runtime("helpers/leanxmss.hex"));
    }

    function _runtime(string memory path) internal returns (address) {
        return PQDeploy.runtime(vm.parseBytes(vm.trim(vm.readFile(path))));
    }

    function _vec(string memory name) internal view returns (Vector memory v) {
        string memory json = vm.readFile(string.concat("test/experimental/vectors/", name));
        v = Vector(vm.parseJsonBytes(json, ".pk"), vm.parseJsonBytes(json, ".message"), vm.parseJsonBytes(json, ".sig"));
    }

    function _verify(address a, Vector memory v) internal pure returns (bool) {
        // both upstream verifiers have this one function
        return ILeanSphincs(a).verify(v.pk, v.message, v.sig);
    }

    /// the vector verifies; a byte flipped every 61 bytes of the signature, or in any byte of
    /// the key or the message, is refused
    function _check(address a, Vector memory v) internal pure {
        assertTrue(_verify(a, v));
        for (uint256 i = 0; i < v.sig.length; i += 61) {
            v.sig[i] ^= 0x01;
            assertFalse(_verify(a, v), vm.toString(i));
            v.sig[i] ^= 0x01;
        }
        for (uint256 i = 0; i < 40; i++) {
            v.pk[i] ^= 0x80;
            assertFalse(_verify(a, v));
            v.pk[i] ^= 0x80;
            v.message[i] ^= 0x80;
            assertFalse(_verify(a, v));
            v.message[i] ^= 0x80;
        }
    }

    function test_leanSphincs() public view {
        _check(address(sphincs), _vec("lean_sphincs.json"));
    }

    function test_leanXmss() public view {
        _check(address(xmss), _vec("lean_xmss.json"));
    }

    function test_gas_verify() public view {
        _gas("leanSPHINCS", address(sphincs), _vec("lean_sphincs.json"));
        _gas("leanXMSS", address(xmss), _vec("lean_xmss.json"));
    }

    function _gas(string memory name, address a, Vector memory v) internal view {
        uint256 g = gasleft();
        bool ok = _verify(a, v);
        g -= gasleft();
        assertTrue(ok);
        bytes memory cd = abi.encodeCall(ILeanSphincs.verify, (v.pk, v.message, v.sig));
        uint256 zeros;
        for (uint256 i = 0; i < cd.length; i++) {
            if (cd[i] == 0) zeros++;
        }
        uint256 standard = 4 * zeros + 16 * (cd.length - zeros);
        console.log(name);
        console.log("  execution", g, "calldata", standard);
        console.log("  transaction", 21000 + g + standard);
        console.log("  floor EIP-7623 (today)", 21000 + 10 * (zeros + 4 * (cd.length - zeros)));
        console.log("  floor EIP-7976 (64/byte)", 21000 + 64 * cd.length);
    }
}
