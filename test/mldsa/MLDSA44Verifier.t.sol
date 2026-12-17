// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Base} from "../Base.sol";
import {KATDilithiumTest} from "./dilithiumKATS.t.sol";
import {ZKNOX_dilithium} from "../../src/mldsa/ZKNOX_dilithium.sol";
import {MLDSA44Verifier} from "../../src/mldsa/MLDSA44Verifier.sol";
import {shake256AnyCompact} from "../../src/mldsa/ZKNOX_shake_compact.sol";
import {CtxShake, shakeUpdate, shakeDigest} from "../../src/mldsa/ZKNOX_shake.sol";

/// answers any call with the hash of the calldata it received
contract EchoHash {
    address public f1600Helper;

    fallback(bytes calldata) external returns (bytes memory) {
        return abi.encode(keccak256(msg.data));
    }
}

/// Keys and signatures from the noble post-quantum JS library (vectors/gen.mjs)
/// and the upstream KAT.
contract MLDSA44VerifierTest is Base, KATDilithiumTest {
    bytes4 constant OK = 0x024ad318;
    bytes4 constant NO = 0xffffffff;
    string json;

    struct Vector {
        bytes ctx;
        bytes m;
        bytes pk;
        bytes sig;
    }

    function setUp() public override(Base, KATDilithiumTest) {
        Base.setUp();
        dilithium = d.mldsa44.verifier();
        json = vm.readFile("test/mldsa/vectors/mldsa44.json");
    }

    function _noble(uint256 i) internal view returns (Vector memory v) {
        string memory at = string.concat(".vectors[", vm.toString(i), "]");
        v.pk = vm.parseJsonBytes(json, string.concat(at, ".pk"));
        v.m = vm.parseJsonBytes(json, string.concat(at, ".m"));
        v.ctx = vm.parseJsonBytes(json, string.concat(at, ".ctx"));
        v.sig = vm.parseJsonBytes(json, string.concat(at, ".sig"));
    }

    /// the on-chain expansion of the upstream KAT public key is, byte for byte,
    /// the expanded key the upstream Python reference produced for it
    function test_register_matches_upstream_expansion() public {
        (bytes memory expanded, bytes memory m, bytes memory sig) = _vector();
        bytes memory key = d.mldsa44.register(vm.parseJsonBytes(json, ".upstreamKatPk"));
        address ptr = address(bytes20(key));
        bytes memory code = ptr.code;
        assertEq(code.length, expanded.length + 1);
        assertEq(keccak256(abi.encodePacked(bytes1(0), expanded)), keccak256(code));
        assertTrue(d.mldsa44.registered(ptr));
        assertTrue(d.mldsa44.verifyMessage(key, m, sig, ""));
    }

    function test_noble_vectors() public {
        for (uint256 i = 0; i < 4; i++) {
            Vector memory v = _noble(i);
            bytes memory key = d.mldsa44.register(v.pk);
            assertTrue(d.mldsa44.verifyMessage(key, v.m, v.sig, v.ctx), "valid signature refused");
            // the ERC-7913 entry has an empty context
            assertEq(d.mldsa44.verify(key, bytes32(v.m), v.sig), v.ctx.length == 0 ? OK : NO);

            v.sig[100 + i] ^= 0x01;
            assertFalse(d.mldsa44.verifyMessage(key, v.m, v.sig, v.ctx));
            assertEq(d.mldsa44.verify(key, bytes32(v.m), v.sig), NO);
            v.sig[100 + i] ^= 0x01;
            v.m[i] ^= 0x80;
            assertFalse(d.mldsa44.verifyMessage(key, v.m, v.sig, v.ctx));
            v.m[i] ^= 0x80;
            assertFalse(d.mldsa44.verifyMessage(key, v.m, v.sig, "x"));
            bytes memory other = d.mldsa44.register(_noble((i + 1) % 4).pk);
            assertFalse(d.mldsa44.verifyMessage(other, v.m, v.sig, v.ctx));
        }
    }

    function test_keys() public {
        Vector memory v = _noble(0);
        vm.expectRevert(MLDSA44Verifier.BadPublicKeyLength.selector);
        d.mldsa44.register(new bytes(1311));
        vm.expectRevert(MLDSA44Verifier.BadPublicKeyLength.selector);
        d.mldsa44.register(new bytes(1313));

        // only keys that register created: an expanded key stored by someone
        // else, this contract, the raw public key, nothing
        (bytes memory expanded,,) = _vector();
        address foreign;
        bytes memory init = abi.encodePacked(hex"61", uint16(expanded.length + 1), hex"8061000b5f395ff3", bytes1(0), expanded);
        assembly {
            foreign := create(0, add(init, 32), mload(init))
        }
        assertEq(foreign.code.length, expanded.length + 1);
        assertEq(d.mldsa44.verify(abi.encodePacked(foreign), bytes32(v.m), v.sig), NO);
        assertFalse(d.mldsa44.verifyMessage(abi.encodePacked(foreign), v.m, v.sig, ""));
        assertEq(d.mldsa44.verify(abi.encodePacked(address(this)), bytes32(v.m), v.sig), NO);
        assertEq(d.mldsa44.verify(v.pk, bytes32(v.m), v.sig), NO);
        assertEq(d.mldsa44.verify("", bytes32(v.m), v.sig), NO);
    }

    /// the hand-built call to the kernel is byte for byte the ABI encoding, for
    /// both entry points and for lengths that do and do not fill a word
    function test_calldata_is_abi_encoding() public {
        (bytes memory expanded,, bytes memory sig) = _vector();
        MLDSA44Verifier echo = new MLDSA44Verifier(ZKNOX_dilithium(address(new EchoHash())));
        bytes memory key = d.mldsa44.register(vm.parseJsonBytes(json, ".upstreamKatPk"));
        // mark the pointer registered in `echo` (mapping at slot 0)
        vm.store(address(echo), keccak256(abi.encode(address(bytes20(key)), uint256(0))), bytes32(uint256(1)));
        assertTrue(echo.registered(address(bytes20(key))));

        uint8[6] memory lens = [0, 1, 31, 32, 33, 64];
        for (uint256 i = 0; i < lens.length; i++) {
            bytes memory m = new bytes(lens[i]);
            bytes memory ctx = new bytes(lens[lens.length - 1 - i]);
            for (uint256 k = 0; k < m.length; k++) m[k] = bytes1(uint8(k + 1));
            for (uint256 k = 0; k < ctx.length; k++) ctx[k] = bytes1(uint8(0xff - k));
            (bool ok, bytes memory ret) =
                address(echo).staticcall(abi.encodeCall(echo.verifyMessage, (key, m, sig, ctx)));
            assertTrue(ok);
            assertEq(
                bytes32(ret),
                keccak256(abi.encodeWithSignature("verify(bytes,bytes,bytes,bytes)", expanded, m, sig, ctx))
            );
        }
        bytes32 m32 = keccak256("m");
        (bool ok32, bytes memory ret32) = address(echo).staticcall(abi.encodeCall(echo.verify, (key, m32, sig)));
        assertTrue(ok32);
        assertEq(bytes32(ret32), keccak256(abi.encodeWithSignature("verify(bytes,bytes32,bytes)", expanded, m32, sig)));
    }

    /// the helper takes an 800-byte input for a raw permutation; SHAKE256 of
    /// that length must still be SHAKE256
    function test_shake_reserved_lengths() public view {
        uint16[8] memory lens = [uint16(0), 135, 136, 799, 800, 801, 802, 832];
        for (uint256 k = 0; k < lens.length; k++) {
            bytes memory m = new bytes(lens[k]);
            for (uint256 i = 0; i < m.length; i++) {
                m[i] = bytes1(uint8(i * 7 + k));
            }
            CtxShake memory ctx;
            ctx = shakeUpdate(ctx, m);
            assertEq(shake256AnyCompact(m, 64, d.mldsaKeccak), shakeDigest(ctx, 64), "shake256 mismatch");
        }
    }

    function test_gas() public {
        Vector memory v = _noble(0);
        uint256 g = gasleft();
        bytes memory key = d.mldsa44.register(v.pk);
        emit log_named_uint("ML-DSA-44 register (once per key, execution)", g - gasleft());
        bytes memory code = address(bytes20(key)).code;
        bytes memory expanded = new bytes(code.length - 1);
        for (uint256 i = 0; i < expanded.length; i++) expanded[i] = code[i + 1];

        _cool(address(d.mldsa44));
        _cool(address(dilithium));
        _cool(d.mldsaKeccak);
        _cool(address(bytes20(key)));
        g = gasleft();
        bytes4 r = d.mldsa44.verify(key, bytes32(v.m), v.sig);
        g -= gasleft();
        assertEq(r, OK);
        _report("ML-DSA-44 verify", g, abi.encodeCall(d.mldsa44.verify, (key, bytes32(v.m), v.sig)));

        _cool(address(dilithium));
        _cool(d.mldsaKeccak);
        g = gasleft();
        dilithium.verify(expanded, bytes32(v.m), v.sig);
        g -= gasleft();
        _report(
            "ML-DSA-44 upstream, key in calldata",
            g,
            abi.encodeWithSignature("verify(bytes,bytes32,bytes)", expanded, bytes32(v.m), v.sig)
        );
    }
}
