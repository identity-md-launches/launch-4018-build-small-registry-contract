// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {SealRegistry} from "../src/SealRegistry.sol";

// Only the Foundry cheatcodes used here. No library install or fork is required.
interface SealVm {
    struct Log {
        bytes32[] topics;
        bytes data;
        address emitter;
    }

    function warp(uint256 time) external;
    function prank(address sender) external;
    function startPrank(address sender) external;
    function stopPrank() external;
    function recordLogs() external;
    function getRecordedLogs() external returns (Log[] memory);
    function expectRevert(bytes calldata reason) external;
    function deal(address account, uint256 balance) external;
    function assume(bool condition) external;
}

contract SealRegistryTest {
    SealVm private constant vm = SealVm(address(uint160(uint256(keccak256("hevm cheat code")))));
    address private constant AUTHOR = 0x1234567890AbcdEF1234567890aBcdef12345678;
    uint64 private constant START = 1_791_234_567;
    bytes32 private constant INPUT = keccak256("input");
    bytes32 private constant OUTPUT = keccak256("output");
    SealRegistry private registry;

    function setUp() public {
        registry = new SealRegistry();
        vm.warp(START);
    }

    // Both vector results were computed off-chain with Cast and a zero-filled
    // 128-byte buffer. The tag, digests and 20-byte address start at 0, 32, 64 and 108.
    function testTextVectorAndTokenFreeAccess() public {
        // Preserve leading spaces, CRLF, a decomposed accent and trailing whitespace.
        bytes32 input = keccak256(unicode"  Résumé?\r\n");
        bytes32 output = keccak256(unicode"Cafe\u0301 ☕\n ");
        bytes32 expected = 0x2e76315c939bbd58594691d1fab1b133d05cbde392d0c6bcae6b24131e79f39d;

        // A fresh caller on an empty chain can use all five methods.
        vm.startPrank(AUTHOR);
        require(registry.sealCount() == 0, "initial count");
        require(registry.computeHash(input, output, AUTHOR) == expected, "text vector");
        require(registry.sealIdByHash(expected) == 0, "unexpected initial match");
        vm.recordLogs();
        uint256 id = registry.seal(input, output, "review");
        _assertEvent(id, expected, AUTHOR, START, "review");
        require(id == 1 && registry.sealCount() == 1, "first ID");
        require(registry.sealIdByHash(expected) == id, "text lookup");
        _assertRecord(id, expected, AUTHOR, START, "review");
        vm.stopPrank();
    }

    function testBinaryFileVectorAndEmptyLabel() public {
        bytes32 input = keccak256(hex"00ff8041000d0a");
        bytes32 output = keccak256(hex"89ff000a80fe0020");
        bytes32 expected = 0x9a783bb32d2fc86f244f50d876fb647314e84f8e81d06f367b4288d42b8b1b9f;
        // Anyone can verify a fingerprint for someone else.
        require(registry.computeHash(input, output, AUTHOR) == expected, "file vector");
        vm.prank(AUTHOR);
        uint256 id = registry.seal(input, output, "");
        _assertRecord(id, expected, AUTHOR, START, "");
        require(registry.sealIdByHash(expected) == id, "file lookup");
        bytes32 changed = keccak256(hex"89ff000a80fe0021");
        require(registry.computeHash(input, changed, AUTHOR) != expected, "missed changed byte");
    }

    function testDuplicatesKeepFirstIdAcrossCreatorsAndTimes() public {
        bytes32 first = registry.computeHash(INPUT, OUTPUT, AUTHOR);
        bytes32 other = registry.computeHash(INPUT, OUTPUT, address(this));
        require(first != other, "creator omitted");

        vm.prank(AUTHOR);
        require(registry.seal(INPUT, OUTPUT, "original") == 1, "ID 1");
        require(registry.seal(INPUT, OUTPUT, "contract caller") == 2, "ID 2");
        vm.warp(START + 37);
        vm.recordLogs();
        vm.prank(AUTHOR);
        require(registry.seal(INPUT, OUTPUT, "later") == 3, "ID 3");
        _assertEvent(3, first, AUTHOR, START + 37, "later");

        require(registry.sealCount() == 3, "count after duplicate");
        require(registry.sealIdByHash(first) == 1, "duplicate replaced first ID");
        require(registry.sealIdByHash(other) == 2, "other creator lost");
        _assertRecord(1, first, AUTHOR, START, "original");
        _assertRecord(2, other, address(this), START, "contract caller");
        _assertRecord(3, first, AUTHOR, START + 37, "later");
    }

    function testUnknownIdsAndHashReturnEmptyResults() public {
        registry.seal(INPUT, OUTPUT, "");
        _assertRecord(0, bytes32(0), address(0), 0, "");
        _assertRecord(2, bytes32(0), address(0), 0, "");
        _assertRecord(type(uint256).max, bytes32(0), address(0), 0, "");
        require(registry.sealIdByHash(keccak256("unknown")) == 0, "unknown hash");
    }

    function testLabelWith80FourByteCharactersRoundTrips() public {
        string memory label = _eightyCopies(unicode"🦭");
        require(bytes(label).length == 320, "fixture length");
        bytes32 hash = registry.computeHash(INPUT, OUTPUT, address(this));
        vm.recordLogs();
        uint256 id = registry.seal(INPUT, OUTPUT, label);
        _assertEvent(id, hash, address(this), START, label);
        _assertRecord(id, hash, address(this), START, label);
    }

    function testLabelLimitCountsCodePointsAndRevertsAtomically() public {
        string memory label = _eightyCopies("x");
        require(registry.seal(INPUT, OUTPUT, label) == 1, "80 ASCII");
        vm.expectRevert("Invalid label");
        registry.seal(INPUT, OUTPUT, string.concat(label, "x"));
        string memory unicodeLabel = _eightyCopies(unicode"界");
        vm.expectRevert("Invalid label");
        registry.seal(OUTPUT, INPUT, string.concat(unicodeLabel, unicode"é"));
        require(registry.sealCount() == 1, "rejected label consumed ID");
        require(registry.sealIdByHash(registry.computeHash(OUTPUT, INPUT, address(this))) == 0, "unexpected lookup");
        require(registry.seal(OUTPUT, INPUT, unicodeLabel) == 2, "gap after rejection");
        _assertRecord(1, registry.computeHash(INPUT, OUTPUT, address(this)), address(this), START, label);
    }

    function testUtf8BoundaryValuesPreservedVerbatim() public {
        // U+0000, 007F, 0080, 07FF, 0800, D7FF, E000, FFFF, 10000 and 10FFFF.
        bytes memory boundaries = hex"007fc280dfbfe0a080ed9fbfee8080efbfbff0908080f48fbfbf";
        string memory label = string.concat(" ", string(boundaries), " ");
        uint256 id = registry.seal(INPUT, OUTPUT, label);
        _assertRecord(id, registry.computeHash(INPUT, OUTPUT, address(this)), address(this), START, label);
    }

    function testMalformedUtf8IsRejected() public {
        _rejectMalformed(hex"80"); // lone continuation
        _rejectMalformed(hex"c080"); // overlong encodings
        _rejectMalformed(hex"e09fbf");
        _rejectMalformed(hex"f08fbfbf");
        _rejectMalformed(hex"eda080"); // surrogate
        _rejectMalformed(hex"f4908080"); // above U+10FFFF
        _rejectMalformed(hex"f5808080");
        _rejectMalformed(hex"61e282"); // truncated
        _rejectMalformed(hex"f09fa641"); // non-continuation
        require(registry.sealCount() == 0, "malformed label stored");
    }

    function testTimestampDoesNotSilentlyTruncate() public {
        vm.warp(type(uint64).max);
        registry.seal(INPUT, OUTPUT, "");
        vm.warp(uint256(type(uint64).max) + 1);
        vm.expectRevert("Timestamp overflow");
        registry.seal(INPUT, OUTPUT, "");
        require(registry.sealCount() == 1, "overflow consumed ID");
        _assertRecord(1, registry.computeHash(INPUT, OUTPUT, address(this)), address(this), type(uint64).max, "");
    }

    function testEtherAndUnsupportedOperationsAreRejected() public {
        uint256 id = registry.seal(INPUT, OUTPUT, "kept");
        vm.deal(address(this), 1 ether);
        (bool paid,) = address(registry).call{value: 1}(abi.encodeCall(registry.seal, (INPUT, OUTPUT, "fee")));
        (bool sent,) = address(registry).call{value: 1}("");
        (bool edited,) = address(registry).call(abi.encodeWithSignature("editSeal(uint256,string)", id, "changed"));
        (bool removed,) = address(registry).call(abi.encodeWithSignature("deleteSeal(uint256)", id));
        require(!paid && !sent && address(registry).balance == 0, "accepted ETH");
        require(!edited && !removed, "unexpected mutation path");
        require(registry.sealCount() == 1, "counter changed");
        _assertRecord(id, registry.computeHash(INPUT, OUTPUT, address(this)), address(this), START, "kept");
    }

    function testFuzzAppendOnly(bytes32 input, bytes32 output, address creator, uint64 time) public {
        vm.assume(creator != address(0));
        vm.warp(time);
        bytes32 hash = registry.computeHash(input, output, creator);
        vm.startPrank(creator);
        require(registry.seal(input, output, "first") == 1, "initial ID");
        require(registry.seal(~input, output, "changed input") == 2, "second ID");
        require(registry.seal(input, ~output, "changed output") == 3, "third ID");
        require(registry.seal(input, output, "first") == 4, "exact duplicate ID");
        vm.stopPrank();
        require(registry.sealCount() == 4, "count");
        require(registry.sealIdByHash(hash) == 1, "first ID changed");
        require(registry.sealIdByHash(registry.computeHash(~input, output, creator)) == 2, "input lookup");
        require(registry.sealIdByHash(registry.computeHash(input, ~output, creator)) == 3, "output lookup");
        _assertRecord(1, hash, creator, time, "first");
        _assertRecord(4, hash, creator, time, "first");
    }

    function _assertRecord(uint256 id, bytes32 hash, address creator, uint64 time, string memory label) private view {
        (bytes32 actual, address sender, uint64 at, string memory text) = registry.getSeal(id);
        require(actual == hash, "record hash");
        require(sender == creator, "record creator");
        require(at == time, "record time");
        require(keccak256(bytes(text)) == keccak256(bytes(label)), "record label");
    }

    function _assertEvent(uint256 id, bytes32 hash, address creator, uint64 time, string memory label) private {
        SealVm.Log[] memory logs = vm.getRecordedLogs();
        require(logs.length == 1 && logs[0].emitter == address(registry), "event count or emitter");
        bytes32[] memory topics = logs[0].topics;
        require(topics.length == 4, "indexed fields");
        require(topics[0] == keccak256("Sealed(uint256,address,bytes32,uint64,string)"), "event signature");
        require(topics[1] == bytes32(id), "indexed ID");
        require(topics[2] == bytes32(uint256(uint160(creator))), "indexed creator");
        require(topics[3] == hash, "indexed hash");
        require(keccak256(logs[0].data) == keccak256(abi.encode(time, label)), "event data");
    }

    function _eightyCopies(string memory unit) private pure returns (string memory label) {
        for (uint256 i = 0; i < 80; ++i) {
            label = string.concat(label, unit);
        }
    }

    function _rejectMalformed(bytes memory data) private {
        vm.expectRevert("Invalid label");
        registry.seal(INPUT, OUTPUT, string(data));
    }
}
