// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {SLHDSASHA2128sVerifier} from "../../src/slhdsa/SLHDSASHA2128sVerifier.sol";

/// keys and signatures from the noble post-quantum JS library (vectors/gen.mjs)
contract SLHDSASHA2128sVerifierTest is Test {
    SLHDSASHA2128sVerifier slh;
    string json;

    struct Vector {
        bytes ctx;
        bytes m;
        bytes pk;
        bytes sig;
    }

    function setUp() public {
        slh = new SLHDSASHA2128sVerifier();
        json = vm.readFile("test/slhdsa/vectors/slhdsa_sha2_128s.json");
    }

    function _vec(uint256 i) internal view returns (Vector memory v) {
        string memory at = string.concat(".vectors[", vm.toString(i), "]");
        v.pk = vm.parseJsonBytes(json, string.concat(at, ".pk"));
        v.m = vm.parseJsonBytes(json, string.concat(at, ".m"));
        v.ctx = vm.parseJsonBytes(json, string.concat(at, ".ctx"));
        v.sig = vm.parseJsonBytes(json, string.concat(at, ".sig"));
    }

    function test_vectors_verify() public view {
        for (uint256 i = 0; i < 4; i++) {
            Vector memory v = _vec(i);
            assertTrue(slh.verifyMessage(v.pk, v.m, v.sig, v.ctx), vm.toString(i));
            if (v.m.length == 32) {
                // the bytes32 entry has an empty context
                bytes4 r = slh.verify(v.pk, bytes32(v.m), v.sig);
                assertEq(r, v.ctx.length == 0 ? bytes4(keccak256("verify(bytes,bytes32,bytes)")) : bytes4(0xFFFFFFFF));
            }
        }
    }

    /// one flipped bit in each part of the signature, in the message, the
    /// context and the key is refused
    function test_rejects() public view {
        Vector memory v = _vec(1);
        // R, a FORS secret value, a FORS authentication node, the first and last
        // WOTS chain values of the bottom layer, an XMSS authentication node, the
        // top layer, the last byte
        uint16[9] memory at = [uint16(0), 16, 40, 2928, 3472, 3500, 7200, 7855, 15];
        for (uint256 k = 0; k < at.length; k++) {
            v.sig[at[k]] ^= 0x01;
            assertFalse(slh.verifyMessage(v.pk, v.m, v.sig, v.ctx), vm.toString(at[k]));
            v.sig[at[k]] ^= 0x01;
        }
        assertTrue(slh.verifyMessage(v.pk, v.m, v.sig, v.ctx));

        v.m[31] ^= 0x01;
        assertFalse(slh.verifyMessage(v.pk, v.m, v.sig, v.ctx));
        v.m[31] ^= 0x01;
        assertFalse(slh.verifyMessage(v.pk, v.m, v.sig, ""));
        assertFalse(slh.verifyMessage(v.pk, v.m, v.sig, "ctx-2"));
        v.pk[0] ^= 0x01; // PK.seed
        assertFalse(slh.verifyMessage(v.pk, v.m, v.sig, v.ctx));
        v.pk[0] ^= 0x01;
        v.pk[31] ^= 0x01; // PK.root
        assertFalse(slh.verifyMessage(v.pk, v.m, v.sig, v.ctx));
        v.pk[31] ^= 0x01;
        assertFalse(slh.verifyMessage(_vec(0).pk, v.m, v.sig, v.ctx));
    }

    function test_malformed_lengths() public {
        Vector memory v = _vec(0);
        assertFalse(slh.verifyMessage(v.pk, v.m, abi.encodePacked(v.sig, bytes1(0)), v.ctx));
        assertFalse(slh.verifyMessage(v.pk, v.m, new bytes(7855), v.ctx));
        assertFalse(slh.verifyMessage(abi.encodePacked(v.pk, bytes1(0)), v.m, v.sig, v.ctx));
        assertFalse(slh.verifyMessage(v.pk, v.m, v.sig, new bytes(256)));
        assertEq(slh.verify(v.pk, bytes32(v.m), new bytes(0)), bytes4(0xFFFFFFFF));
        assertEq(slh.register(v.pk), v.pk);
        vm.expectRevert(SLHDSASHA2128sVerifier.BadPublicKey.selector);
        slh.register(new bytes(31));
    }

    function test_gas_verify() public view {
        uint256 worst;
        uint256 best = type(uint256).max;
        bytes memory cd;
        for (uint256 i = 0; i < 4; i += 2) {
            Vector memory v = _vec(i);
            if (v.m.length != 32) continue;
            uint256 g = gasleft();
            bytes4 r = slh.verify(v.pk, bytes32(v.m), v.sig);
            g -= gasleft();
            assertEq(r, bytes4(keccak256("verify(bytes,bytes32,bytes)")));
            if (g > worst) worst = g;
            if (g < best) best = g;
            cd = abi.encodeWithSignature("verify(bytes,bytes32,bytes)", v.pk, bytes32(v.m), v.sig);
        }
        uint256 zeros;
        for (uint256 i = 0; i < cd.length; i++) {
            if (cd[i] == 0) zeros++;
        }
        uint256 standard = 4 * zeros + 16 * (cd.length - zeros);
        console.log("SLH-DSA-SHA2-128s");
        console.log("  execution", worst, "calldata", standard);
        console.log("  transaction", 21000 + worst + standard);
        console.log("  floor EIP-7976 (64/byte)", 21000 + 64 * cd.length);
    }
}
