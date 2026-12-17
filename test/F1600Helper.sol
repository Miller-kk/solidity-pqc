// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Vm} from "forge-std/Vm.sol";

/// Deploys a Keccak-f[1600] helper (raw runtime hex under test/) for the tests.
library F1600Helper {
    function deploy(Vm vm) internal returns (address helper) {
        return deploy(vm, "helpers/f1600_170.hex");
    }

    function deploy(Vm vm, string memory path) internal returns (address helper) {
        bytes memory runtime = vm.parseBytes(vm.trim(vm.readFile(path)));
        bytes memory initCode = abi.encodePacked(hex"61", uint16(runtime.length), hex"8061000b5f395ff3", runtime);
        assembly {
            helper := create(0, add(initCode, 32), mload(initCode))
        }
        require(helper != address(0), "f1600: CREATE failed");
    }
}
