// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

import {SealTestBase, ISeal, Vm} from "./helpers/SealTestBase.sol";

/// @dev A contract wallet: its owner is the transaction origin, the wallet is the caller.
contract Wallet {
    function sealTwice(ISeal registry, bytes32 input, bytes32 output) external returns (uint256 a, uint256 b) {
        a = registry.seal(input, output, "one");
        b = registry.seal(input, output, "two");
    }

    function sealThenRevert(ISeal registry, bytes32 input, bytes32 output) external {
        registry.seal(input, output, "undone");
        revert("wallet reverted");
    }
}

/// @dev Seals before it has any code.
contract SealsWhileDeploying {
    uint256 public immutable id;

    constructor(ISeal registry, bytes32 input, bytes32 output) {
        id = registry.seal(input, output, "constructor");
    }
}

contract SealRegistryAdversarialTest is SealTestBase {
    // ---------------------------------------------------------------- hash vectors

    // Every digest and result below was computed outside Solidity by a separate Keccak-256
    // implementation over the 128-byte preimage and checked against `cast keccak`.

    function testVectorEmptyInputAndOutputAndHighestAddress() public {
        address creator = address(type(uint160).max);
        bytes32 empty = 0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470;
        require(keccak256("") == empty, "empty digest");
        _checkVector(empty, empty, creator, 0xeced8939255e937a798a7d6ba55b007cd10efd8cb725df52d1d174f00a7ca4de);
    }

    /// @dev Byte order mark, tab, CRLF, CJK, emoji and trailing newlines are all part of the text.
    ///      The composed and decomposed forms of one word are different results.
    function testVectorTextIsNotTrimmedOrNormalized() public {
        address creator = address(0x1234);
        bytes32 input = keccak256(unicode"\ufeffPrompt:\tnaïve 東京 🦭\r\n");
        bytes32 decomposed = keccak256(unicode"  re\u0301sume\u0301 \u200d\n\n");
        bytes32 composed = keccak256(unicode"  r\u00e9sum\u00e9 \u200d\n\n");
        require(input == 0xc98bdb335c21789950fc21e3ee1102302367835a2c58f5ed27c5d3adf43008a7, "input digest");
        require(decomposed == 0x1b3679b11b076df24c58ec86e5f843288384eb816cb042b2d5e08f8ccb41ae6c, "NFD digest");
        require(composed == 0x5e222c345f166b531e59a3ba4da484f19c19926f13e587909d6ff8f42c3dba8d, "NFC digest");
        _checkVector(input, decomposed, creator, 0xe7591987547d8e36d6706a3ea69e0abde96e4f02d5c935ca797706e260619b1d);
        _checkVector(input, composed, creator, 0x05e188a648a9c329bff21d3651bdbfe5783ceb4e96a10ad6f61e3567fe6cd602);
    }

    /// @dev One file holds every byte value once; the other is one byte longer than a Keccak block.
    function testVectorFilesOfEveryByteValueAndPastOneHashBlock() public {
        bytes memory every = new bytes(256);
        for (uint256 i; i < 256; ++i) {
            every[i] = bytes1(uint8(i));
        }
        bytes memory long = new bytes(137);
        for (uint256 i; i < 137; ++i) {
            long[i] = 0xff;
        }
        require(
            keccak256(every) == 0xdc924469b334aed2a19fac7252e9961aea41f8d91996366029dbe0884229bf36, "input file digest"
        );
        require(
            keccak256(long) == 0xb00891248c94192303027a8e95a1fc8dc700c0c599733f5c2af5865da2047c3e, "output file digest"
        );
        _checkVector(
            keccak256(every),
            keccak256(long),
            0x00d8dA6bF26964af9d7EEd9E03E53415D37aA960,
            0x24b836f7abf7736e3da4b1d05c9bc9bc13079e4e2cd965b52c5e0e163d21947c
        );
    }

    /// @dev What the website relies on: changing any one bit of what was sealed is noticed.
    function testFuzzHashMatchesBriefAndEveryArgumentMatters(bytes32 input, bytes32 output, address creator, uint8 bit)
        public
        view
    {
        bytes32 hash = registry.computeHash(input, output, creator);
        require(hash == _expectedHash(input, output, creator), "hash method");
        bytes32 flip = bytes32(uint256(1) << bit);
        require(registry.computeHash(input ^ flip, output, creator) != hash, "input ignored");
        require(registry.computeHash(input, output ^ flip, creator) != hash, "output ignored");
        address other = address(uint160(creator) ^ uint160(1) << (bit % 160));
        require(registry.computeHash(input, output, other) != hash, "creator ignored");
        if (input != output) require(registry.computeHash(output, input, creator) != hash, "order ignored");
    }

    // ---------------------------------------------------------------- ids, creators and duplicates

    function testZeroDigestsAreAnOrdinarySeal() public {
        bytes32 hash = _expectedHash(0, 0, ALICE);
        require(_sealAs(ALICE, 0, 0, "") == 1, "id");
        _assertSeal(1, hash, ALICE, START, "");
        require(registry.sealIdByHash(hash) == 1, "lookup");
        require(registry.sealIdByHash(0) == 0, "zero hash is not a seal");
    }

    function testUnknownLookupsBeforeAndAfterTheFirstSeal() public {
        _assertMissing(0);
        _assertMissing(1);
        _sealAs(ALICE, INPUT, OUTPUT, "first");
        _assertMissing(0);
        _assertMissing(2);
        _assertMissing(type(uint256).max);
        // Digests are not seal hashes, and one caller's seal is not another's.
        require(registry.sealIdByHash(INPUT) == 0 && registry.sealIdByHash(OUTPUT) == 0, "digest found");
        require(registry.sealIdByHash(_expectedHash(INPUT, OUTPUT, BOB)) == 0, "found for another creator");
        require(registry.sealIdByHash(_expectedHash(OUTPUT, INPUT, ALICE)) == 0, "found with swapped digests");
    }

    /// @dev Someone who copies pending digests gets their own record and cannot take the author's lookup.
    function testCopyingDigestsFirstDoesNotTakeTheAuthorsHash() public {
        require(_sealAs(BOB, INPUT, OUTPUT, "copied") == 1, "copy id");
        require(registry.sealIdByHash(_expectedHash(INPUT, OUTPUT, ALICE)) == 0, "author's hash taken");
        require(_sealAs(ALICE, INPUT, OUTPUT, "author") == 2, "author id");
        require(registry.sealIdByHash(_expectedHash(INPUT, OUTPUT, ALICE)) == 2, "author's lookup");
        _assertSeal(1, _expectedHash(INPUT, OUTPUT, BOB), BOB, START, "copied");
        _assertSeal(2, _expectedHash(INPUT, OUTPUT, ALICE), ALICE, START, "author");
    }

    function testCreatorIsTheCallerNotTheTransactionOrigin() public {
        Wallet wallet = new Wallet();
        vm.recordLogs();
        vm.prank(ALICE, ALICE);
        (uint256 a, uint256 b) = wallet.sealTwice(registry, INPUT, OUTPUT);
        Vm.Log[] memory logs = vm.getRecordedLogs();

        // Two seals in one transaction: consecutive ids, one event each, first id kept.
        bytes32 hash = _expectedHash(INPUT, OUTPUT, address(wallet));
        require(a == 1 && b == 2 && logs.length == 2, "two seals in one transaction");
        _assertSealedLog(logs[0], 1, hash, address(wallet), START, "one");
        _assertSealedLog(logs[1], 2, hash, address(wallet), START, "two");
        _assertSeal(1, hash, address(wallet), START, "one");
        _assertSeal(2, hash, address(wallet), START, "two");
        require(registry.sealIdByHash(hash) == 1, "first id");
        require(registry.sealIdByHash(_expectedHash(INPUT, OUTPUT, ALICE)) == 0, "recorded the origin");
    }

    function testContractCanSealFromItsConstructor() public {
        SealsWhileDeploying sealer = new SealsWhileDeploying(registry, INPUT, OUTPUT);
        require(sealer.id() == 1, "id");
        _assertSeal(1, _expectedHash(INPUT, OUTPUT, address(sealer)), address(sealer), START, "constructor");
    }

    function testSealUndoneByItsCallerLeavesNoGap() public {
        Wallet wallet = new Wallet();
        (bool ok,) = address(wallet).call(abi.encodeCall(Wallet.sealThenRevert, (registry, INPUT, OUTPUT)));
        require(!ok && registry.sealCount() == 0, "undone seal counted");
        require(registry.sealIdByHash(_expectedHash(INPUT, OUTPUT, address(wallet))) == 0, "undone seal found");
        _assertMissing(1);
        require(_sealAs(ALICE, INPUT, OUTPUT, "") == 1, "gap after an undone seal");
    }

    /// @dev Time zero must not make a record look absent.
    function testSealAtTimeZeroIsStillFound() public {
        vm.warp(0);
        _sealAs(ALICE, INPUT, OUTPUT, "genesis");
        _assertSeal(1, _expectedHash(INPUT, OUTPUT, ALICE), ALICE, 0, "genesis");
    }

    // ---------------------------------------------------------------- labels

    /// @dev Around the 32-byte boundary Solidity switches how a string is stored.
    function testLabelsAroundStorageBoundariesRoundTrip() public {
        uint8[10] memory lengths = [0, 1, 30, 31, 32, 33, 63, 64, 65, 80];
        for (uint256 i; i < lengths.length; ++i) {
            string memory label = _repeat("z", lengths[i]);
            vm.recordLogs();
            uint256 id = _sealAs(ALICE, INPUT, OUTPUT, label);
            Vm.Log[] memory logs = vm.getRecordedLogs();
            require(id == i + 1 && logs.length == 1, "one id and one event");
            _assertSealedLog(logs[0], id, _expectedHash(INPUT, OUTPUT, ALICE), ALICE, START, label);
        }
        for (uint256 i; i < lengths.length; ++i) {
            _assertSeal(i + 1, _expectedHash(INPUT, OUTPUT, ALICE), ALICE, START, _repeat("z", lengths[i]));
        }
    }

    /// @dev The website's input holds 80 UTF-16 units, so these are the widest labels it can send.
    function testWidestLabelsTheWebsiteCanSend() public {
        string[4] memory labels = [
            _repeat(unicode"é", 80), // two bytes, one unit
            _repeat(unicode"界", 80), // three bytes, one unit
            _repeat(unicode"🦭", 40), // four bytes, two units
            _repeat(unicode"\ufffd", 80) // what a browser sends for a split surrogate pair
        ];
        for (uint256 i; i < labels.length; ++i) {
            uint256 id = _sealAs(ALICE, INPUT, OUTPUT, labels[i]);
            _assertSeal(id, _expectedHash(INPUT, OUTPUT, ALICE), ALICE, START, labels[i]);
        }
        // A joined emoji and a flag are several code points each and must survive unsplit.
        string memory joined = unicode"👩🏽‍💻 🇯🇵 Ünïcödé \u202eabc";
        _assertSeal(_sealAs(ALICE, INPUT, OUTPUT, joined), _expectedHash(INPUT, OUTPUT, ALICE), ALICE, START, joined);
    }

    function testLabelsOver80CharactersAreRefused() public {
        _assertLabelRefused(bytes(_repeat("x", 81)));
        _assertLabelRefused(bytes(_repeat(unicode"é", 81)));
        _assertLabelRefused(bytes(_repeat(unicode"界", 81)));
        _assertLabelRefused(bytes(_repeat(unicode"🦭", 81)));
        // The 81st character is incomplete or malformed rather than whole.
        _assertLabelRefused(bytes.concat(bytes(_repeat("x", 80)), hex"f0"));
        _assertLabelRefused(bytes.concat(bytes(_repeat("x", 80)), hex"80"));
        // Far over the limit.
        _assertLabelRefused(new bytes(20_000));
    }

    /// @dev Every lead byte with second bytes on each side of every limit in the UTF-8 table.
    function testEveryLeadByteAgainstTheUtf8Table() public {
        bytes10 nextBytes = hex"007f808f909fa0bfc0ff";
        for (uint256 lead; lead < 256; ++lead) {
            uint256 size = lead < 0xe0 ? 2 : lead < 0xf0 ? 3 : 4;
            for (uint256 i; i < 10; ++i) {
                bytes memory label = new bytes(size);
                label[0] = bytes1(uint8(lead));
                label[1] = nextBytes[i];
                for (uint256 j = 2; j < size; ++j) {
                    label[j] = j == 2 ? bytes1(0x80) : bytes1(0xbf);
                }
                _assertMatchesReference(label);
            }
        }
    }

    function testFuzzValidUnicodeUpTo80IsStoredExactly(uint256 seed, uint256 characters) public {
        characters = characters % 81;
        bytes memory label = _randomText(seed, characters);
        (bool valid, uint256 count) = _reference(label);
        require(valid && count == characters, "generator");
        vm.recordLogs();
        uint256 id = _sealAs(ALICE, INPUT, OUTPUT, string(label));
        Vm.Log[] memory logs = vm.getRecordedLogs();
        require(logs.length == 1, "one event");
        _assertSealedLog(logs[0], id, _expectedHash(INPUT, OUTPUT, ALICE), ALICE, START, string(label));
        _assertSeal(id, _expectedHash(INPUT, OUTPUT, ALICE), ALICE, START, string(label));
    }

    function testFuzzValidUnicodeOver80IsRefused(uint256 seed, uint256 extra) public {
        _assertLabelRefused(_randomText(seed, 81 + extra % 40));
    }

    /// @dev Damages one byte or cuts the text short, then compares with a second decoder.
    function testFuzzDamagedUnicodeMatchesReference(uint256 seed, uint256 characters, uint256 at, uint8 value) public {
        bytes memory label = _randomText(seed, 1 + characters % 82);
        at %= label.length;
        if (seed & 1 == 0) {
            label[at] = bytes1(value);
        } else {
            assembly ("memory-safe") { mstore(label, at) }
        }
        _assertMatchesReference(label);
    }

    // ---------------------------------------------------------------- hostile calldata

    /// @dev Unused bytes after a label must not reach the record or the event.
    function testDirtyPaddingAfterTheLabelIsDropped() public {
        uint8[4] memory lengths = [1, 31, 33, 79];
        for (uint256 i; i < lengths.length; ++i) {
            string memory label = _repeat("p", lengths[i]);
            bytes memory data = abi.encodeCall(ISeal.seal, (INPUT, OUTPUT, label));
            for (uint256 j = 4 + 4 * 32 + lengths[i]; j < data.length; ++j) {
                data[j] = 0xff;
            }
            vm.recordLogs();
            vm.prank(ALICE);
            (bool ok, bytes memory returned) = address(registry).call(bytes.concat(data, hex"deadbeef"));
            Vm.Log[] memory logs = vm.getRecordedLogs();
            require(ok && abi.decode(returned, (uint256)) == i + 1 && logs.length == 1, "seal");
            _assertSealedLog(logs[0], i + 1, _expectedHash(INPUT, OUTPUT, ALICE), ALICE, START, label);
            _assertSeal(i + 1, _expectedHash(INPUT, OUTPUT, ALICE), ALICE, START, label);
        }
    }

    function testMalformedCalldataIsRefused() public {
        bytes4 selector = ISeal.seal.selector;
        _assertCallFails(abi.encodePacked(selector));
        _assertCallFails(abi.encodePacked(selector, INPUT, OUTPUT));
        // The label's position or length points past the end, or wraps around.
        _assertCallFails(abi.encodePacked(selector, INPUT, OUTPUT, uint256(0x60)));
        _assertCallFails(abi.encodePacked(selector, INPUT, OUTPUT, uint256(0x60), uint256(33), INPUT));
        _assertCallFails(abi.encodePacked(selector, INPUT, OUTPUT, uint256(0x60), type(uint256).max, INPUT));
        _assertCallFails(abi.encodePacked(selector, INPUT, OUTPUT, type(uint256).max, uint256(1), INPUT));
        // An address argument with bits above the 160th would hash differently on the website.
        _assertCallFails(abi.encodePacked(ISeal.computeHash.selector, INPUT, OUTPUT, uint256(1) << 160 | 0xA11CE));
    }

    // ---------------------------------------------------------------- append-only, free and open

    function testInterfaceSelectorsMatchTheBrief() public pure {
        // Computed with `cast sig` from the signatures in the brief.
        require(ISeal.seal.selector == 0x4c4af001, "seal");
        require(ISeal.sealCount.selector == 0x726804ab, "sealCount");
        require(ISeal.getSeal.selector == 0x2c945c75, "getSeal");
        require(ISeal.sealIdByHash.selector == 0x2e4e5d6e, "sealIdByHash");
        require(ISeal.computeHash.selector == 0xb068feaa, "computeHash");
    }

    /// @dev The registry has the five functions in the brief and nothing else, for its deployer too.
    function testFuzzNoOtherFunctionExists(bytes4 selector, bytes calldata arguments, bool asDeployer) public {
        if (_isKnown(selector)) return;
        _assertNoFunction(selector, arguments, asDeployer ? address(this) : ALICE);
    }

    function testCommonAdminFunctionsDoNotExist() public {
        string[16] memory names = [
            "owner()",
            "transferOwnership(address)",
            "renounceOwnership()",
            "pause()",
            "unpause()",
            "initialize()",
            "initialize(address)",
            "upgradeTo(address)",
            "upgradeToAndCall(address,bytes)",
            "editSeal(uint256,string)",
            "updateLabel(uint256,string)",
            "deleteSeal(uint256)",
            "removeSeal(uint256)",
            "revoke(uint256)",
            "setFee(uint256)",
            "seal(bytes32,bytes32,string,address)"
        ];
        for (uint256 i; i < names.length; ++i) {
            // forge-lint: disable-next-line(unsafe-typecast)
            _assertNoFunction(bytes4(keccak256(bytes(names[i]))), abi.encode(1, 64, 0, address(this)), address(this));
        }
        _assertCallFails("");
        _assertCallFails(hex"4c4af0");
    }

    /// @dev A second seal of the same work writes the counter and its own record, nothing of the first.
    function testDuplicateWritesNoSlotOfTheEarlierSeal() public {
        string memory label = _repeat(unicode"🦭", 80);
        vm.record();
        _sealAs(ALICE, INPUT, OUTPUT, label);
        (, bytes32[] memory first) = vm.accesses(address(registry));
        vm.record();
        _sealAs(ALICE, INPUT, OUTPUT, label);
        (, bytes32[] memory second) = vm.accesses(address(registry));

        uint256 shared;
        for (uint256 i; i < first.length; ++i) {
            for (uint256 j; j < second.length; ++j) {
                if (first[i] == second[j]) ++shared;
            }
        }
        require(first.length > 12 && second.length == first.length - 1, "writes seen");
        require(shared == 1, "wrote more than the counter in common");
        _assertSeal(1, _expectedHash(INPUT, OUTPUT, ALICE), ALICE, START, label);
    }

    /// @dev A caller with no ETH and no token does all of it, and reads need no transaction.
    function testPennilessCallerCanSealAndRead() public {
        address caller = address(0xCAFE);
        require(caller.balance == 0 && caller.code.length == 0, "fixture");
        require(_sealAs(caller, INPUT, OUTPUT, "free") == 1, "seal");
        bytes32 hash = _expectedHash(INPUT, OUTPUT, caller);
        _assertRead(caller, abi.encodeCall(ISeal.sealCount, ()), abi.encode(1));
        _assertRead(caller, abi.encodeCall(ISeal.getSeal, (1)), abi.encode(hash, caller, START, "free"));
        _assertRead(caller, abi.encodeCall(ISeal.sealIdByHash, (hash)), abi.encode(1));
        _assertRead(caller, abi.encodeCall(ISeal.computeHash, (INPUT, OUTPUT, caller)), abi.encode(hash));
    }

    /// @dev With none of these instructions there is no token or other contract the registry can ask, no
    ///      code it can run in its own storage, and no path that depends on the gas left.
    function testRuntimeCannotCallOutsideItselfOrReadGas() public view {
        bytes memory code = address(registry).code;
        require(code.length > 0, "no runtime");
        bool reachable = true;
        for (uint256 i; i < code.length; ++i) {
            uint8 op = uint8(code[i]);
            if (op == 0x5b) reachable = true;
            if (op >= 0x60 && op <= 0x7f) {
                i += op - 0x5f;
                continue;
            }
            // CREATE, CALL, CALLCODE, DELEGATECALL, CREATE2, STATICCALL and SELFDESTRUCT.
            bool outside =
                op == 0xf0 || op == 0xf1 || op == 0xf2 || op == 0xf4 || op == 0xf5 || op == 0xfa || op == 0xff;
            // GAS, ORIGIN, BALANCE, EXTCODESIZE and EXTCODECOPY.
            bool probes = op == 0x5a || op == 0x32 || op == 0x31 || op == 0x3b || op == 0x3c;
            require(!reachable || !(outside || probes), "outside call or gas check");
            if (op == 0x00 || op == 0x56 || op == 0xf3 || op == 0xfd || op == 0xfe) reachable = false;
        }
    }

    function testEveryFunctionRefusesEther() public {
        vm.deal(address(this), 1 ether);
        bytes[6] memory calls = [
            abi.encodeCall(ISeal.seal, (INPUT, OUTPUT, "")),
            abi.encodeCall(ISeal.sealCount, ()),
            abi.encodeCall(ISeal.getSeal, (1)),
            abi.encodeCall(ISeal.sealIdByHash, (INPUT)),
            abi.encodeCall(ISeal.computeHash, (INPUT, OUTPUT, ALICE)),
            bytes("")
        ];
        for (uint256 i; i < calls.length; ++i) {
            (bool ok,) = address(registry).call{value: 1}(calls[i]);
            require(!ok, "took ether");
        }
        require(address(registry).balance == 0 && registry.sealCount() == 0, "changed");
    }

    /// @dev Finds the lowest gas at which the largest seal does not revert, as a wallet's estimate does. There
    ///      it must be complete, and with any less it must leave nothing.
    function testSealIsCompleteOrAbsentAtAnyGas() public {
        string memory label = _repeat(unicode"🦭", 80);
        bytes memory data = abi.encodeCall(ISeal.seal, (INPUT, OUTPUT, label));
        bytes32 hash = _expectedHash(INPUT, OUTPUT, ALICE);
        uint256 start = vm.snapshotState();
        uint256 fails = 0;
        uint256 passes = 2_000_000;
        while (fails + 1 < passes) {
            uint256 mid = (fails + passes) / 2;
            if (_sealWithGas(data, mid)) {
                passes = mid;
            } else {
                require(registry.sealCount() == 0 && registry.sealIdByHash(hash) == 0, "partial seal");
                _assertMissing(1);
                fails = mid;
            }
            vm.revertToState(start);
        }
        require(passes < 2_000_000, "never sealed");

        vm.recordLogs();
        require(_sealWithGas(data, passes), "seal at a wallet's gas");
        Vm.Log[] memory logs = vm.getRecordedLogs();
        require(logs.length == 1, "event at a wallet's gas");
        _assertSealedLog(logs[0], 1, hash, ALICE, START, label);
        _assertSeal(1, hash, ALICE, START, label);
        require(registry.sealIdByHash(hash) == 1, "lookup at a wallet's gas");
    }

    // ---------------------------------------------------------------- helpers

    function _checkVector(bytes32 input, bytes32 output, address creator, bytes32 expected) private {
        require(registry.computeHash(input, output, creator) == expected, "computed vector");
        uint256 id = _sealAs(creator, input, output, "vector");
        _assertSeal(id, expected, creator, START, "vector");
        require(registry.sealIdByHash(expected) == id, "vector lookup");
    }

    function _sealWithGas(bytes memory data, uint256 gas_) private returns (bool ok) {
        vm.prank(ALICE);
        (ok,) = address(registry).call{gas: gas_}(data);
    }

    function _assertRead(address caller, bytes memory data, bytes memory expected) private {
        vm.prank(caller);
        (bool ok, bytes memory returned) = address(registry).staticcall(data);
        require(ok && keccak256(returned) == keccak256(expected), "read");
    }

    function _assertCallFails(bytes memory data) private {
        uint256 count = registry.sealCount();
        (bool ok,) = address(registry).call(data);
        require(!ok, "call accepted");
        require(registry.sealCount() == count, "count changed");
    }

    function _assertNoFunction(bytes4 selector, bytes memory arguments, address caller) private {
        uint256 id = _sealAs(BOB, INPUT, OUTPUT, "kept");
        vm.prank(caller);
        (bool ok,) = address(registry).call(abi.encodePacked(selector, arguments));
        require(!ok, "unexpected function");
        require(registry.sealCount() == id, "count changed");
        _assertSeal(id, _expectedHash(INPUT, OUTPUT, BOB), BOB, START, "kept");
    }

    function _isKnown(bytes4 selector) private pure returns (bool) {
        return selector == ISeal.seal.selector || selector == ISeal.sealCount.selector
            || selector == ISeal.getSeal.selector || selector == ISeal.sealIdByHash.selector
            || selector == ISeal.computeHash.selector;
    }

    function _assertMatchesReference(bytes memory label) private {
        (bool valid, uint256 count) = _reference(label);
        if (!valid || count > 80) {
            _assertLabelRefused(label);
        } else {
            uint256 id = registry.seal(INPUT, OUTPUT, string(label));
            _assertSeal(id, _expectedHash(INPUT, OUTPUT, address(this)), address(this), START, string(label));
        }
    }

    /// @dev Decodes whole code points and judges the value, unlike the registry, which judges bytes.
    function _reference(bytes memory text) private pure returns (bool valid, uint256 count) {
        uint256 i;
        while (i < text.length) {
            uint256 lead = uint8(text[i]);
            uint256 size = lead >> 7 == 0 ? 1 : lead >> 5 == 6 ? 2 : lead >> 4 == 14 ? 3 : lead >> 3 == 30 ? 4 : 0;
            if (size == 0 || i + size > text.length) return (false, count);
            uint256 value = size == 1 ? lead : lead & (0xff >> (size + 1));
            for (uint256 j = 1; j < size; ++j) {
                uint256 next = uint8(text[i + j]);
                if (next >> 6 != 2) return (false, count);
                value = value << 6 | next & 0x3f;
            }
            if (value > 0x10ffff || value >> 11 == 0x1b || _encode(value).length != size) return (false, count);
            i += size;
            ++count;
        }
        return (true, count);
    }

    function _randomText(uint256 seed, uint256 characters) private pure returns (bytes memory text) {
        for (uint256 i; i < characters; ++i) {
            uint256 random = uint256(keccak256(abi.encode(seed, i)));
            uint256 size = random & 3;
            random >>= 2;
            uint256 value;
            if (size == 0) value = random % 0x80;
            else if (size == 1) value = 0x80 + random % (0x800 - 0x80);
            else if (size == 2) value = 0x800 + random % (0x10000 - 0x800);
            else value = 0x10000 + random % (0x110000 - 0x10000);
            if (value >> 11 == 0x1b) value -= 0x800; // surrogates are not characters
            text = bytes.concat(text, _encode(value));
        }
    }

    function _encode(uint256 value) private pure returns (bytes memory) {
        if (value < 0x80) return abi.encodePacked(uint8(value));
        if (value < 0x800) return abi.encodePacked(uint8(0xc0 | value >> 6), _tail(value, 0));
        if (value < 0x10000) return abi.encodePacked(uint8(0xe0 | value >> 12), _tail(value, 6), _tail(value, 0));
        return abi.encodePacked(uint8(0xf0 | value >> 18), _tail(value, 12), _tail(value, 6), _tail(value, 0));
    }

    function _tail(uint256 value, uint256 shift) private pure returns (uint8) {
        return uint8(0x80 | (value >> shift & 0x3f));
    }
}
