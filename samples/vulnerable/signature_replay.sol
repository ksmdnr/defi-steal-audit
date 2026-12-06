// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IERC20 {
    function transfer(address to, uint256 amount) external returns (bool);
}

/// @notice VULNERABLE: the signed message binds only (account, amount). With
/// no nonce, deadline, or domain separator, one captured signature can be
/// replayed forever — here, on other chains, and on other deployments.
contract ReplayableClaim {
    IERC20 public token;
    address public signer;

    constructor(IERC20 _token, address _signer) {
        token = _token;
        signer = _signer;
    }

    function claim(uint256 amount, bytes calldata signature) external {
        bytes32 digest = keccak256(abi.encodePacked(msg.sender, amount));
        bytes32 ethHash = keccak256(
            abi.encodePacked("\x19Ethereum Signed Message:\n32", digest)
        );
        (bytes32 r, bytes32 s, uint8 v) = _split(signature);
        address recovered = ecrecover(ethHash, v, r, s);
        require(recovered == signer, "bad signature");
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
