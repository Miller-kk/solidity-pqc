// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {F1600Helper} from "../F1600Helper.sol";
import {ZKNOX_falcon8} from "../../src/falcon/ZKNOX_falcon8.sol";

/// Falcon-512 on the 100 NIST round-3 KAT vectors, decoded to the verifier's
/// inputs by upstream (test/falcon/vectors/falcon512_vectors.json).
contract Falcon512Test is Test {
    ZKNOX_falcon8 falcon;
    string json;

    struct Vec {
        bytes msg;
        bytes salt;
        uint256[] s2;
        uint256[] ntth;
    }

    function setUp() public {
        falcon = new ZKNOX_falcon8(F1600Helper.deploy(vm, "helpers/f1600_zknox.hex"));
        json = vm.readFile("test/falcon/vectors/falcon512_vectors.json");
    }

    function _kat(uint256 k) internal view returns (Vec memory v) {
        string memory p = string.concat(".kat[", vm.toString(k), "]");
        v.msg = vm.parseJsonBytes(json, string.concat(p, ".msg"));
        v.salt = vm.parseJsonBytes(json, string.concat(p, ".salt"));
        v.s2 = vm.parseJsonUintArray(json, string.concat(p, ".s2"));
        v.ntth = vm.parseJsonUintArray(json, string.concat(p, ".ntth"));
    }

    function test_all_nist_kat() public view {
        for (uint256 k = 0; k < 100; k++) {
            Vec memory v = _kat(k);
            assertTrue(falcon.verify(v.msg, v.salt, v.s2, v.ntth), vm.toString(k));
        }
    }

    function test_tampered_and_wrong_key() public view {
        Vec memory v = _kat(7);
        Vec memory w = _kat(8);
        assertFalse(falcon.verify(v.msg, v.salt, v.s2, w.ntth));
        assertFalse(falcon.verify(w.msg, v.salt, v.s2, v.ntth));
        v.salt[39] ^= 0x01;
        assertFalse(falcon.verify(v.msg, v.salt, v.s2, v.ntth));
        v.salt[39] ^= 0x01;
        v.s2[11] ^= 1 << 80;
        assertFalse(falcon.verify(v.msg, v.salt, v.s2, v.ntth));
    }

    function test_gas_verify() public {
        Vec memory v = _kat(0);
        bytes memory cd = abi.encodeCall(falcon.verify, (v.msg, v.salt, v.s2, v.ntth));
        uint256 zeros;
        for (uint256 i = 0; i < cd.length; i++) {
            if (cd[i] == 0) zeros++;
        }
        uint256 standard = 4 * zeros + 16 * (cd.length - zeros);
        (bool c,) = address(vm).call(abi.encodeWithSignature("cool(address)", address(falcon)));
        require(c, "cool");
        uint256 g = gasleft();
        bool ok = falcon.verify(v.msg, v.salt, v.s2, v.ntth);
        uint256 execution = g - gasleft();
        assertTrue(ok);
        console.log("execution", execution, "calldata", standard);
        console.log("  transaction", 21000 + execution + standard);
        console.log("  floor EIP-7976 (64/byte)", 21000 + 64 * cd.length);
    }
}
