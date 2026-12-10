## approval.locker report

**owner** `0x1111111111111111111111111111111111111111` · **chain** mainnet · block 18476512 · generated 2026-01-01T00:00:00Z

**5 findings** - 2 vulnerable, 1 undetermined, 1 mutable-risk · at-risk ~$54000000 (1 priced, 4 unpriced)

| # | verdict | triage | kind | token | spender | at-risk | incident |
|---|---------|--------|------|-------|---------|---------|----------|
| 1 | VULNERABLE | known-malicious | erc20 | `0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599` | `0x1FCdb04d0C5364FBd92C73cA8AF9BAA72c269107` | 90000000000  (~$54000000) | erc20-allowance: BadgerDAO Exploiter (Dec 2021 front-end approval phishing, ~$120M total; ~900 byvWBTC from this single victim). |
| 2 | VULNERABLE | unknown-exposure | permit2 | `0x6B175474E89094C44Da98b954EedeAC495271d0F` | `0x000000000000000000000000000000000000dEaD` | 1000000000000000000000 | permit2-signature |
| 3 | UNKNOWN | unknown-exposure | nft | `0x60E4d786628Fea6478F785A6d7e704777c86a7c6` | `0x1E0049783F008A0085193E00003D00cd54003c71` | 2 | nft-operator |
| 4 | ERROR | mutable-risk | erc20 | `0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48` | `0x00000000000000000000000000000000DeaDBeef` | 0 | erc20-allowance |
| 5 | SAFE | legitimate | nft | `0xBC4CA0EdA7647A8aB7C2061c2E118A18a936f13D` | `0x1E0049783F008A0085193E00003D00cd54003c71` | 4 | nft-operator |
