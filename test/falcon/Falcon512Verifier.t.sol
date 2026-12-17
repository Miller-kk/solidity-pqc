// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Base} from "../Base.sol";
import {Falcon512Verifier} from "../../src/falcon/Falcon512Verifier.sol";

/// Standard public keys and signatures: the 100 NIST round-3 KATs and vectors
/// from the noble post-quantum JS library (vectors/gen.mjs).
contract Falcon512VerifierTest is Base {
    bytes4 constant OK = 0x024ad318;
    bytes4 constant NO = 0xffffffff;
    string kat;
    string noble;

    function setUp() public override {
        super.setUp();
        kat = vm.readFile("test/falcon/vectors/falcon512_vectors.json");
        noble = vm.readFile("test/falcon/vectors/falcon512_noble.json");
    }

    function _v(string memory json, string memory list, uint256 i, string memory field)
        internal
        view
        returns (bytes memory)
    {
        return vm.parseJsonBytes(json, string.concat(".", list, "[", vm.toString(i), "].", field));
    }

    /// decoding the standard key and signature on chain gives what the kernel
    /// accepts, on every NIST vector (messages of 33 to 3300 bytes)
    function test_all_nist_kat() public {
        string memory k = kat; // one copy of the 1.2 MB file, not one per read
        for (uint256 i = 0; i < 100; i++) {
            bytes memory key = d.falcon512.register(_v(k, "kat", i, "pk"));
            assertTrue(d.falcon512.verifyMessage(key, _v(k, "kat", i, "msg"), _v(k, "kat", i, "sig")), vm.toString(i));
        }
    }

    /// the stored key is, word for word, the key upstream computed off chain
    function test_register_matches_upstream_key() public {
        string memory k = kat;
        for (uint256 i = 0; i < 100; i += 9) {
            bytes memory key = d.falcon512.register(_v(k, "kat", i, "pk"));
            uint256[] memory want = vm.parseJsonUintArray(k, string.concat(".kat[", vm.toString(i), "].ntth"));
            bytes memory code = address(bytes20(key)).code;
            assertEq(code.length, 1025);
            for (uint256 u = 0; u < 32; u++) {
                uint256 w;
                assembly {
                    w := mload(add(add(code, 33), shl(5, u)))
                }
                assertEq(w, want[u]);
            }
        }
    }

    function test_noble_vectors() public {
        for (uint256 i = 0; i < 4; i++) {
            bytes memory key = d.falcon512.register(_v(noble, "vectors", i, "pk"));
            bytes32 m = bytes32(_v(noble, "vectors", i, "m"));
            bytes memory sig = _v(noble, "vectors", i, "sig");
            assertEq(d.falcon512.verify(key, m, sig), OK);
            assertEq(d.falcon512.verify(key, ~m, sig), NO);
            // the same signature decoded off chain by js/falcon512.mjs
            bytes memory expanded = _v(noble, "vectors", i, "expanded");
            assertEq(expanded.length, 1064);
            assertEq(d.falcon512.verify(key, m, expanded), OK);
            assertEq(d.falcon512.verify(key, ~m, expanded), NO);
            expanded[1063] ^= 0x01;
            assertEq(d.falcon512.verify(key, m, expanded), NO);
            expanded[1063] = 0xff; // a coefficient of 0x..ff >= q in the last word
            expanded[1062] = 0xff;
            assertEq(d.falcon512.verify(key, m, expanded), NO);
            sig[1] ^= 0x01; // nonce
            assertEq(d.falcon512.verify(key, m, sig), NO);
            sig[1] ^= 0x01;
            sig[60] ^= 0x10; // compressed s2
            assertEq(d.falcon512.verify(key, m, sig), NO);
            sig[60] ^= 0x10;
            bytes memory other = d.falcon512.register(_v(noble, "vectors", (i + 1) % 4, "pk"));
            assertEq(d.falcon512.verify(other, m, sig), NO);
        }
    }

    /// one signature has one accepted encoding per form
    function test_encoding_is_strict() public {
        bytes memory key = d.falcon512.register(_v(noble, "vectors", 0, "pk"));
        bytes32 m = bytes32(_v(noble, "vectors", 0, "m"));
        bytes memory sig = _v(noble, "vectors", 0, "sig"); // unpadded
        assertEq(d.falcon512.verify(key, m, sig), OK);

        assertEq(d.falcon512.verify(key, m, abi.encodePacked(sig, bytes1(0))), NO, "trailing byte");
        bytes memory padded = abi.encodePacked(sig, new bytes(666 - sig.length));
        assertEq(d.falcon512.verify(key, m, padded), OK, "padded form");
        padded[665] = 0x01;
        assertEq(d.falcon512.verify(key, m, padded), NO, "non-zero padding");
        assertEq(d.falcon512.verify(key, m, abi.encodePacked(sig, new bytes(667 - sig.length))), NO, "too long");

        bytes memory cut = new bytes(sig.length - 1);
        for (uint256 i = 0; i < cut.length; i++) cut[i] = sig[i];
        assertEq(d.falcon512.verify(key, m, cut), NO, "truncated");
        sig[0] = 0x29;
        assertEq(d.falcon512.verify(key, m, sig), NO, "header");
        assertEq(d.falcon512.verify(key, m, new bytes(41)), NO, "empty");
    }

    function test_keys() public {
        bytes memory pk = _v(noble, "vectors", 0, "pk");
        bytes32 m = bytes32(_v(noble, "vectors", 0, "m"));
        bytes memory sig = _v(noble, "vectors", 0, "sig");

        // only keys that register created
        assertEq(d.falcon512.verify(abi.encodePacked(address(this)), m, sig), NO);
        assertEq(d.falcon512.verify(pk, m, sig), NO);
        assertEq(d.falcon512.verify("", m, sig), NO);

        pk[0] = 0x0a;
        vm.expectRevert(Falcon512Verifier.BadPublicKey.selector);
        d.falcon512.register(pk);
        pk[0] = 0x09;
        // a coefficient of 0x3fff >= q
        pk[1] = 0xff;
        pk[2] |= 0xfc;
        vm.expectRevert(Falcon512Verifier.BadPublicKey.selector);
        d.falcon512.register(pk);
        vm.expectRevert(Falcon512Verifier.BadPublicKey.selector);
        d.falcon512.register(new bytes(896));
    }

    function test_gas() public {
        bytes memory pk = _v(noble, "vectors", 0, "pk");
        bytes32 m = bytes32(_v(noble, "vectors", 0, "m"));
        bytes memory sig = _v(noble, "vectors", 0, "sig");
        uint256 g = gasleft();
        bytes memory key = d.falcon512.register(pk);
        emit log_named_uint("Falcon-512 register (once per key, execution)", g - gasleft());

        _cool(address(d.falcon512));
        _cool(address(d.falcon512.core()));
        _cool(d.falconKeccak);
        _cool(address(bytes20(key)));
        g = gasleft();
        bytes4 r = d.falcon512.verify(key, m, sig);
        g -= gasleft();
        assertEq(r, OK);
        _report("Falcon-512 verify, compressed signature", g, abi.encodeCall(d.falcon512.verify, (key, m, sig)));

        bytes memory expanded = _v(noble, "vectors", 0, "expanded");
        _cool(address(d.falcon512));
        _cool(address(d.falcon512.core()));
        _cool(d.falconKeccak);
        _cool(address(bytes20(key)));
        g = gasleft();
        r = d.falcon512.verify(key, m, expanded);
        g -= gasleft();
        assertEq(r, OK);
        _report("Falcon-512 verify, expanded signature", g, abi.encodeCall(d.falcon512.verify, (key, m, expanded)));
    }
}
