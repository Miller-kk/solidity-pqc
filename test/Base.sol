// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Test, console} from "forge-std/Test.sol";
import {PQDeploy} from "../script/PQDeploy.sol";

/// Deploys everything the way script/Deploy.s.sol does, and prices calldata.
abstract contract Base is Test {
    PQDeploy.Deployment d;

    function setUp() public virtual {
        d = PQDeploy.deploy(
            vm.parseBytes(vm.trim(vm.readFile("helpers/f1600_zknox.hex"))),
            vm.parseBytes(vm.trim(vm.readFile("helpers/f1600_170.hex")))
        );
    }

    // forge-std in lib/ may predate vm.cool
    function _cool(address a) internal {
        (bool ok,) = address(vm).call(abi.encodeWithSignature("cool(address)", a));
        require(ok, "cool");
    }

    /// execution + calldata + 21,000 today, and the EIP-7976 floor (64 gas per byte)
    function _report(string memory name, uint256 execution, bytes memory cd) internal pure {
        uint256 zeros;
        for (uint256 i = 0; i < cd.length; i++) {
            if (cd[i] == 0) zeros++;
        }
        uint256 standard = 4 * zeros + 16 * (cd.length - zeros);
        console.log(name);
        console.log("  execution", execution, "calldata", standard);
        console.log("  transaction", 21000 + execution + standard, "EIP-7976 floor", 21000 + 64 * cd.length);
    }
}
