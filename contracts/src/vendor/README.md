# Third-party code

Copied without changes. Both are MIT licensed and neither has been audited.

| Folder | Source | Commit |
|---|---|---|
| `skale` | https://github.com/skalenetwork/slhdsa-solidity | `30b9d8bdeb2cf28a6fb7f8885b83f14b07049dc6` |
| `glaux` | https://github.com/glaux-eth/slh-dsa-verifier | `a05b3b1a9bfa3473c6a52a7c730f55060a24e5fa` |

`test/fixtures/fips205-sha2-128s.json` also comes from the `skale` repository. It holds NIST's ACVP cases for SLH-DSA-SHA2-128s and signatures from the Python `slh-dsa` package.

`lib/forge-std` and the files in `lib/openzeppelin` (v5.6.1) are unchanged too.
