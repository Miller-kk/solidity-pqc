// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {console} from "forge-std/Test.sol";
import {SSTORE2} from "sstore2/SSTORE2.sol";
import {ISigVerifier} from "InterfaceVerifier/IVerifier.sol";
import {KATDilithiumTest} from "./dilithiumKATS.t.sol";
import {F1600Helper} from "../F1600Helper.sol";
import {ZKNOX_dilithium} from "../../src/mldsa/ZKNOX_dilithium.sol";
import {MLDSA44CodeKey} from "../../src/mldsa/MLDSA44CodeKey.sol";
import {BadPubKeyBlob} from "../../src/mldsa/ZKNOX_dilithium_core_packed.sol";
import {shake256AnyCompact} from "../../src/mldsa/ZKNOX_shake_compact.sol";
import {CtxShake, shakeUpdate, shakeDigest} from "../../src/mldsa/ZKNOX_shake.sol";

/// answers any call with the hash of the calldata it received
contract EchoHash {
    address public f1600Helper;

    fallback(bytes calldata) external returns (bytes memory) {
        return abi.encode(keccak256(msg.data));
    }
}

contract CodeKeyTest is KATDilithiumTest {
    MLDSA44CodeKey store;
    address helper;
    string json;

    struct Vector {
        bytes ctx;
        bytes m;
        bytes pk;
        bytes sig;
    }

    function setUp() public override {
        helper = F1600Helper.deploy(vm);
        dilithium = new ZKNOX_dilithium(helper);
        store = new MLDSA44CodeKey(dilithium);
        json = vm.readFile("test/mldsa/vectors/mldsa44.json");
    }

    function _noble(uint256 i) internal view returns (Vector memory v) {
        string memory at = string.concat(".vectors[", vm.toString(i), "]");
        v.pk = vm.parseJsonBytes(json, string.concat(at, ".pk"));
        v.m = vm.parseJsonBytes(json, string.concat(at, ".m"));
        v.ctx = vm.parseJsonBytes(json, string.concat(at, ".ctx"));
        v.sig = vm.parseJsonBytes(json, string.concat(at, ".sig"));
    }

    // forge-std in lib/ may predate vm.cool
    function _cool(address a) internal {
        (bool ok,) = address(vm).call(abi.encodeWithSignature("cool(address)", a));
        require(ok, "cool");
    }

    function _calldataGas(bytes memory cd) internal pure returns (uint256 standard, uint256 floor7623, uint256 floor7976) {
        uint256 zeros;
        for (uint256 i = 0; i < cd.length; i++) {
            if (cd[i] == 0) zeros++;
        }
        uint256 nonZero = cd.length - zeros;
        standard = 4 * zeros + 16 * nonZero;
        floor7623 = 10 * (zeros + 4 * nonZero);
        floor7976 = 64 * cd.length;
    }

    /// the on-chain expansion of the upstream KAT public key is, byte for byte,
    /// the expanded key the upstream Python reference produced for it
    function test_register_matches_upstream_expansion() public {
        (bytes memory expanded, bytes memory m, bytes memory sig) = _vector();
        address ptr = store.register(vm.parseJsonBytes(json, ".upstreamKatPk"));
        assertEq(SSTORE2.read(ptr), expanded);
        assertTrue(store.registered(ptr));
        assertTrue(store.verify(ptr, m, sig, ""));
    }

    /// keys and signatures from the noble post-quantum JS library, both entry points
    function test_noble_vectors() public {
        for (uint256 i = 0; i < 4; i++) {
            Vector memory v = _noble(i);
            address ptr = store.register(v.pk);
            assertTrue(store.verify(ptr, v.m, v.sig, v.ctx), "valid signature refused");
            bytes4 r = store.verify(ptr, bytes32(v.m), v.sig);
            // the bytes32 entry has an empty context
            assertEq(r, v.ctx.length == 0 ? ISigVerifier.verify.selector : bytes4(0xFFFFFFFF));

            v.sig[100 + i] ^= 0x01;
            assertFalse(store.verify(ptr, v.m, v.sig, v.ctx));
            assertEq(store.verify(ptr, bytes32(v.m), v.sig), bytes4(0xFFFFFFFF));
            v.sig[100 + i] ^= 0x01;
            v.m[i] ^= 0x80;
            assertFalse(store.verify(ptr, v.m, v.sig, v.ctx));
            v.m[i] ^= 0x80;
            assertFalse(store.verify(ptr, v.m, v.sig, "x"));
            // another key
            address other = store.register(_noble((i + 1) % 4).pk);
            assertFalse(store.verify(other, v.m, v.sig, v.ctx));
        }
    }

    function test_register_and_pointer_rejects() public {
        Vector memory v = _noble(0);
        vm.expectRevert(MLDSA44CodeKey.BadPublicKeyLength.selector);
        store.register(new bytes(1311));
        vm.expectRevert(MLDSA44CodeKey.BadPublicKeyLength.selector);
        store.register(new bytes(1313));

        // no key behind the pointer: revert, never true
        vm.expectRevert(BadPubKeyBlob.selector);
        store.verify(address(0xdead), v.m, v.sig, v.ctx);
        vm.expectRevert(BadPubKeyBlob.selector);
        store.verify(address(this), v.m, v.sig, v.ctx);

        // a blob that did not come from register is not registered
        (bytes memory expanded,,) = _vector();
        assertFalse(store.registered(SSTORE2.write(expanded)));
    }

    /// the hand-built call to the verifier is byte for byte the ABI encoding,
    /// for both entry points and for lengths that do and do not fill a word
    function test_codeKey_calldata_is_abi_encoding() public {
        (bytes memory key,, bytes memory sig) = _vector();
        MLDSA44CodeKey echo = new MLDSA44CodeKey(ZKNOX_dilithium(address(new EchoHash())));
        address ptr = SSTORE2.write(key);
        uint8[6] memory lens = [0, 1, 31, 32, 33, 64];
        for (uint256 i = 0; i < lens.length; i++) {
            bytes memory m = new bytes(lens[i]);
            bytes memory ctx = new bytes(lens[lens.length - 1 - i]);
            for (uint256 k = 0; k < m.length; k++) m[k] = bytes1(uint8(k + 1));
            for (uint256 k = 0; k < ctx.length; k++) ctx[k] = bytes1(uint8(0xff - k));
            (bool ok, bytes memory ret) = address(echo).staticcall(
                abi.encodeWithSignature("verify(address,bytes,bytes,bytes)", ptr, m, sig, ctx)
            );
            assertTrue(ok);
            assertEq(
                bytes32(ret), keccak256(abi.encodeWithSignature("verify(bytes,bytes,bytes,bytes)", key, m, sig, ctx))
            );
        }
        bytes32 m32 = keccak256("m");
        (bool ok32, bytes memory ret32) =
            address(echo).staticcall(abi.encodeWithSignature("verify(address,bytes32,bytes)", ptr, m32, sig));
        assertTrue(ok32);
        assertEq(bytes32(ret32), keccak256(abi.encodeWithSignature("verify(bytes,bytes32,bytes)", key, m32, sig)));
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
            assertEq(shake256AnyCompact(m, 64, helper), shakeDigest(ctx, 64), "shake256 mismatch");
        }
    }

    function test_gas_codeKey_vs_calldataKey() public {
        Vector memory v = _noble(0);
        uint256 g = gasleft();
        address ptr = store.register(v.pk);
        console.log("register (once per key, execution):", g - gasleft());
        bytes memory key = SSTORE2.read(ptr);

        _cool(ptr);
        _cool(address(dilithium));
        _cool(helper);
        g = gasleft();
        store.verify(ptr, bytes32(v.m), v.sig);
        uint256 execCode = g - gasleft();

        _cool(address(dilithium));
        _cool(helper);
        g = gasleft();
        dilithium.verify(key, bytes32(v.m), v.sig);
        uint256 execCalldata = g - gasleft();

        (uint256 cdCode, uint256 f1, uint256 g1) =
            _calldataGas(abi.encodeWithSignature("verify(address,bytes32,bytes)", ptr, bytes32(v.m), v.sig));
        (uint256 cdCalldata, uint256 f2, uint256 g2) =
            _calldataGas(abi.encodeWithSignature("verify(bytes,bytes32,bytes)", key, bytes32(v.m), v.sig));

        console.log("key in calldata: execution", execCalldata, "calldata", cdCalldata);
        console.log("  transaction", 21000 + execCalldata + cdCalldata);
        console.log("  floor EIP-7623", 21000 + f2, "floor EIP-7976 (64/byte)", 21000 + g2);
        console.log("key in code:     execution", execCode, "calldata", cdCode);
        console.log("  transaction", 21000 + execCode + cdCode);
        console.log("  floor EIP-7623", 21000 + f1, "floor EIP-7976 (64/byte)", 21000 + g1);
    }
}
