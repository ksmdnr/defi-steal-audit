// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice FIXED: EIP-712 typed data bound to this contract and chain via a
/// domain separator, with a per-account nonce that increments on use and a
/// deadline after which the signature is worthless.
contract BoundClaim {
    IERC20 public token;
    address public signer;

    bytes32 public immutable DOMAIN_SEPARATOR;
    bytes32 public constant CLAIM_TYPEHASH =
        keccak256("Claim(address account,uint256 amount,uint256 nonce,uint256 deadline)");

    mapping(address => uint256) public nonces;

    constructor(IERC20 _token, address _signer) {
        token = _token;
        signer = _signer;
        DOMAIN_SEPARATOR = keccak256(
            abi.encode(
                keccak256("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
                keccak256(bytes("BoundClaim")),
                keccak256(bytes("1")),
                block.chainid,
                address(this)
            )
        );
    }

    function claim(uint256 amount, uint256 deadline, bytes calldata signature) external {
        require(block.timestamp <= deadline, "signature expired");
        uint256 nonce = nonces[msg.sender];
        bytes32 structHash = keccak256(
            abi.encode(CLAIM_TYPEHASH, msg.sender, amount, nonce, deadline)
        );
        bytes32 digest = keccak256(abi.encodePacked("\x19\x01", DOMAIN_SEPARATOR, structHash));
        (bytes32 r, bytes32 s, uint8 v) = _split(signature);
        address recovered = ecrecover(digest, v, r, s);
        require(recovered == signer, "bad signature");
        nonces[msg.sender] = nonce + 1;
        require(token.transfer(msg.sender, amount), "transfer failed");
    }

    function _split(bytes calldata sig)
        internal
        pure
        returns (bytes32 r, bytes32 s, uint8 v)
    {
        require(sig.length == 65, "bad signature length");
        r = bytes32(sig[0:32]);
        s = bytes32(sig[32:64]);
        v = uint8(sig[64]);
    }
}
