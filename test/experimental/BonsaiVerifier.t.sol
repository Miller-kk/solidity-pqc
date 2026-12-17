// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {BonsaiVerifier} from "../../src/experimental/BonsaiVerifier.sol";

/// The 36 cases of valargroup/bonsai's kat.json (zpq-blake2-160 0.4.0): valid
/// signatures in both key modes, with and without context, and the rejections
/// the reference lists.
contract BonsaiVerifierTest is Test {
    BonsaiVerifier bonsai;
    string json;

    function setUp() public {
        bonsai = new BonsaiVerifier();
        json = vm.readFile("test/experimental/vectors/bonsai_kat.json");
    }

    function _b(uint256 i, string memory field) internal view returns (bytes memory) {
        return vm.parseJsonBytes(json, string.concat(".cases[", vm.toString(i), "].", field));
    }

    function test_kat() public view {
        string memory j = json;
        uint256 accepted;
        for (uint256 i = 0; i < 36; i++) {
            string memory at = string.concat(".cases[", vm.toString(i), "]");
            bool want = vm.parseJsonBool(j, string.concat(at, ".valid"));
            bool got = bonsai.verifyMessage(_b(i, "pk"), _b(i, "m"), _b(i, "sig"), _b(i, "ctx"));
            assertEq(got, want, vm.parseJsonString(j, string.concat(at, ".name")));
            if (got) accepted++;
        }
        assertEq(accepted, 11);
    }

    /// the ERC-7913 entry: a 32-byte message with an empty context
    function test_erc7913_entry() public {
        // case 2 is "32-byte-message"
        bytes memory pk = _b(2, "pk");
        bytes32 m = bytes32(_b(2, "m"));
        bytes memory sig = _b(2, "sig");
        assertEq(_b(2, "m").length, 32);
        assertEq(bonsai.verify(pk, m, sig), bytes4(0x024ad318));
        assertEq(bonsai.verify(pk, ~m, sig), bytes4(0xffffffff));
        assertEq(bonsai.register(pk), pk);
        vm.expectRevert(BonsaiVerifier.BadPublicKey.selector);
        bonsai.register(new bytes(39));
    }

    /// one changed byte at a stride over the whole signature is refused
    function test_signature_bytes_are_checked() public view {
        bytes memory pk = _b(2, "pk");
        bytes32 m = bytes32(_b(2, "m"));
        bytes memory sig = _b(2, "sig");
        for (uint256 i = 0; i < 7812; i += 131) {
            sig[i] ^= bytes1(uint8(1 << (i % 8)));
            assertEq(bonsai.verify(pk, m, sig), bytes4(0xffffffff), vm.toString(i));
            sig[i] ^= bytes1(uint8(1 << (i % 8)));
        }
        assertEq(bonsai.verify(pk, m, sig), bytes4(0x024ad318));
    }

    function test_gas() public view {
        bytes memory pk = _b(2, "pk");
        bytes32 m = bytes32(_b(2, "m"));
        bytes memory sig = _b(2, "sig");
        uint256 g = gasleft();
        bytes4 r = bonsai.verify(pk, m, sig);
        g -= gasleft();
        assertEq(r, bytes4(0x024ad318));
        bytes memory cd = abi.encodeCall(bonsai.verify, (pk, m, sig));
        uint256 zeros;
        for (uint256 i = 0; i < cd.length; i++) {
            if (cd[i] == 0) zeros++;
        }
        uint256 standard = 4 * zeros + 16 * (cd.length - zeros);
        console.log("Bonsai verify");
        console.log("  execution", g, "calldata", standard);
        console.log("  transaction", 21000 + g + standard, "EIP-7976 floor", 21000 + 64 * cd.length);
    }
}
