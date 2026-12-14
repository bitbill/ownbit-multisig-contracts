pragma solidity >=0.8.0 <0.9.0;

// Proxy Contract
contract OwnbitMultiSigProxy {
    address public immutable implementation;

    event Funded(address from, uint256 value);

    constructor(address _implementation, address[] memory _owners, uint _required) {
        require(_implementation.code.length > 0, "Implementation has no code");
        (bool versionOk, bytes memory versionData) = _implementation.staticcall(abi.encodeWithSignature("getVersion()"));
        require(versionOk && versionData.length == 32 && abi.decode(versionData, (uint256)) == 13, "Wrong implementation version");
        implementation = _implementation;
        bytes memory initData = abi.encodeWithSignature("initialize(address[],uint256)", _owners, _required);
        (bool success, ) = implementation.delegatecall(initData);
        require(success, "Initialization failed");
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

