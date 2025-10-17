# OrAudit

## Introduction

This repository provides **OrAudit**, the tool introduced in paper "Towards Secure Oracle Usage: Understanding and Detecting the Vulnerabilities in Oracle Contracts on the Blockchain".

OrAudit is a static analysis tool designed to detect Oracle Consumer Contract Vulnerabilities (OCCVs). It is an extension built on top of [Slither](https://crytic.github.io/slither/slither.html), a widely-used static analysis framework for Solidity.

Specifically, OrAudit extends Slither by implementing three custom detectors:
- [oracle-data-check](https://github.com/OrAudit/OrAudit/blob/main/slither/detectors/functions/oracle_data_check.py)
- [oracle-interface-check](https://github.com/OrAudit/OrAudit/blob/main/slither/detectors/functions/oracle_interface_check.py)
- [oracle-protection-check](https://github.com/OrAudit/OrAudit/blob/main/slither/detectors/functions/oracle_protection_check.py)

These detectors are designed to detect the following types of vulnerabilities:

| Phase            | ID       | Vulnerability                          |
|-----------------|----------|----------------------------------------|
| Request Handling | OCCV-1  | Missing request cancellation interface |
|                  | OCCV-2  | Missing withdrawal after payment        |
|                  | OCCV-3  | Missing request access control          |
|                  | OCCV-4  | Missing request circuit breaker         |
|                  | OCCV-5  | Missing request upgrade mechanism       |
|                  | OCCV-6  | Improper request error handling         |
|                  | OCCV-7  | Revert in oracle request fulfillment   |
|                  | OCCV-8  | Insecure oracle interface usage         |
|                  | OCCV-9  | Excessive request gas usage             |
| Data Processing  | OCCV-10 | Insufficient data availability checks  |
|                  | OCCV-11 | Insufficient data integrity checks     |
|                  | OCCV-12 | Improper modification of oracle data   |


For detailed descriptions of these vulnerabilities, please refer to the Section.4 of the paper "Towards Secure Oracle Usage: Understanding and Detecting the Vulnerabilities in Oracle Contracts on the Blockchain".

## Usage

### Applicability Scope
Currently, OrAudit supports the detection of source code for oracle consumer contracts from four major oracle providers. The supported oracle services are as follows:

Index | Provider | Service | Dependency
--- | --- | --- | ---
1|Chainlink|[Data Feed](https://docs.chain.link/data-feeds)| AggregatorV3Interface, AccessControlledOffchainAggregator
2|Chainlink|[Data Stream](https://docs.chain.link/data-streams)|StreamsLookupCompatibleInterface
3|Chainlink|[Any API](https://docs.chain.link/any-api/introduction)|ChainlinkClient
4|Chainlink|[Functions](https://docs.chain.link/chainlink-functions)|FunctionsClient
5|Chainlink|[VRF](https://docs.chain.link/vrf)|VRFConsumerBaseV2, VRFV2WrapperConsumerBase, VRFConsumerBaseV2Plus, VRFV2PlusWrapperConsumerBase
6|Pyth|[Data Feed](https://docs.pyth.network/price-feeds)|IPyth
7|Pyth|[Data Stream](https://docs.pyth.network/lazer)|PythLazer
8|Pyth|[VRF](https://docs.pyth.network/entropy)|IEntropyConsumer
9|Chronicle|[Data Feed](https://docs.chroniclelabs.org/Developers/start)|IChronicle
10|Redstone|[Data Feed](https://docs.redstone.finance/docs/dapps/redstone-pull/)|RedstoneConsumerBase

### Dependency
Slither requires Python 3.8+ and [solc](https://github.com/ethereum/solidity/), the Solidity compiler. We recommend using [solc-select](https://github.com/crytic/solc-select) to conveniently switch between solc versions according to the detected contracts.

### Installation

```bash
git clone https://github.com/OrAudit/OrAudit.git && cd slither
python3 -m pip install .
```

### Execution Command

For local contracts, please use the following command:
```console
slither --detect oracle-data-check,oracle-interface-check,oracle-protection-check YourContractPath
```

For deployed contracts on Etherscan, please use the following command:
```console
slither --detect oracle-data-check,oracle-interface-check,oracle-protection-check ContractAddreess --etherscan-apikey YourApiKey
```
You can obtain YourApiKey by visiting https://etherscan.io/apidashboard. For contracts deployed on other blockchains, please refer to [Etherscan options](https://github.com/crytic/crytic-compile/wiki/Configuration#etherscan-options) and replace with the corresponding APIKEY.

## License

OrAudit, built on top of [Slither](https://crytic.github.io/slither/slither.html), also follows the AGPLv3 license.