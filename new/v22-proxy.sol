// SPDX-License-Identifier: MIT
pragma solidity >=0.8.0 <0.9.0;

// Proxy Contract
contract OwnbitMultiSigProxy {
    address public immutable implementation;

    event Funded(address indexed from, uint256 value);
    
    /// @param _owners          initial owners (admins)
    /// @param _signers         initial signers (for spending)
    /// @param _weights         weights for signers, aligned with _signers
    /// @param _ownerRequired   owner approvals required for config changes
    /// @param _signRequired    weighted threshold required for spending
    constructor(address _implementation, 
        address[] memory _owners,
        address[] memory _signers,
        uint256[] memory _weights,
        uint256 _ownerRequired,
        uint256 _signRequired
    ) {
        require(_implementation.code.length > 0, "Implementation has no code");
        (bool versionOk, bytes memory versionData) = _implementation.staticcall(abi.encodeWithSignature("getVersion()"));
        require(versionOk && versionData.length == 32 && abi.decode(versionData, (uint256)) == 22, "Wrong implementation version");
        implementation = _implementation;
        bytes memory initData = abi.encodeWithSignature(
            "initialize(address[],address[],uint256[],uint256,uint256)",
            _owners,
            _signers,
            _weights,
            _ownerRequired,
            _signRequired
        );

        (bool success, bytes memory returndata) = implementation.delegatecall(initData);
        if (!success) {
            if (returndata.length == 0) revert("Initialization failed");
            assembly {
                revert(add(returndata, 32), mload(returndata))
            }
        }
    }

    // Accept stipend-limited ETH transfers without a delegatecall.
    receive() external payable {
        emit Funded(msg.sender, msg.value);
    }

    fallback() external payable {
        address target = implementation;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let result := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch result
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }

}
