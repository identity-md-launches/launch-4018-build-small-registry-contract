// SPDX-License-Identifier: MIT
pragma solidity 0.8.26;

/// @notice Append-only record of fingerprints submitted by Ethereum addresses.
contract SealRegistry {
    struct Seal {
        bytes32 hash;
        address creator;
        uint64 sealedAt;
        string label;
    }

    event Sealed(uint256 indexed id, address indexed creator, bytes32 indexed hash, uint64 sealedAt, string label);

    bytes32 private constant DOMAIN = "SEAL_V1";
    uint256 private constant MAX_LABEL_CHARACTERS = 80;

    uint256 public sealCount;
    mapping(uint256 id => Seal) private _seals;

    /// @notice First ID for a fingerprint, or zero if it has never been recorded.
    mapping(bytes32 hash => uint256) public sealIdByHash;

    /// @notice Record two precomputed digests under the immediate caller's address.
    function seal(bytes32 inputHash, bytes32 outputHash, string calldata label) external returns (uint256 id) {
        require(_validLabel(bytes(label)), "Invalid label");
        bytes32 hash = computeHash(inputHash, outputHash, msg.sender);

        // Guard the narrowing conversion so the record always contains the exact block time.
        require(block.timestamp <= type(uint64).max, "Timestamp overflow");
        uint64 sealedAt = uint64(block.timestamp);

        id = ++sealCount;
        _seals[id] = Seal(hash, msg.sender, sealedAt, label);
        if (sealIdByHash[hash] == 0) {
            sealIdByHash[hash] = id;
        }
        emit Sealed(id, msg.sender, hash, sealedAt, label);
    }

    /// @notice Unassigned IDs, including zero, return the empty record with a zero creator.
    function getSeal(uint256 id)
        external
        view
        returns (bytes32 hash, address creator, uint64 sealedAt, string memory label)
    {
        Seal storage record = _seals[id];
        return (record.hash, record.creator, record.sealedAt, record.label);
    }

    /// @notice Reproduce the website's SEAL_V1 fingerprint for any creator.
    function computeHash(bytes32 inputHash, bytes32 outputHash, address creator) public view returns (bytes32) {
        return keccak256(abi.encode(DOMAIN, inputHash, outputHash, creator));
    }

    // Solidity strings can contain arbitrary bytes. Count UTF-8 code points and
    // keep malformed text out of records and logs decoded by the website.
    function _validLabel(bytes calldata data) private pure returns (bool) {
        uint256 i = 0;
        for (uint256 count = 0; i < data.length && count < MAX_LABEL_CHARACTERS; ++count) {
            uint8 first = uint8(data[i++]);
            if (first < 0x80) continue;
            if (first < 0xc2 || first > 0xf4) return false;

            uint256 end = i + (first < 0xe0 ? 1 : first < 0xf0 ? 2 : 3);
            if (end > data.length) return false;

            // Exclude overlong sequences, surrogates and values above U+10FFFF.
            uint8 second = uint8(data[i]);
            if (first == 0xe0 && second < 0xa0) return false;
            if (first == 0xed && second >= 0xa0) return false;
            if (first == 0xf0 && second < 0x90) return false;
            if (first == 0xf4 && second >= 0x90) return false;

            while (i < end) {
                if ((data[i++] & 0xc0) != 0x80) return false;
            }
        }
        return i == data.length;
    }
}
