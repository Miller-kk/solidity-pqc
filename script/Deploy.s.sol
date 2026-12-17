// SPDX-License-Identifier: MIT
pragma solidity ^0.8.25;

import {Script, console} from "forge-std/Script.sol";
import {PQDeploy} from "./PQDeploy.sol";

/// forge script script/Deploy.s.sol --rpc-url <url> --broadcast --private-key <key>
contract Deploy is Script {
    function run() external returns (PQDeploy.Deployment memory d) {
        bytes memory falconKeccak = vm.parseBytes(vm.trim(vm.readFile("helpers/f1600_zknox.hex")));
        bytes memory mldsaKeccak = vm.parseBytes(vm.trim(vm.readFile("helpers/f1600_170.hex")));
        vm.startBroadcast();
        d = PQDeploy.deploy(falconKeccak, mldsaKeccak);
        vm.stopBroadcast();
        console.log("Falcon512Verifier       ", address(d.falcon512));
        console.log("MLDSA44Verifier         ", address(d.mldsa44));
        console.log("SLHDSASHA2128sVerifier  ", address(d.slhdsaSha2128s));
    }
}
