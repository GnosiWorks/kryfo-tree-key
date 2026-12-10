# Kryfo Tree Key models and vector generators

The scripts that make the test vectors in ../vectors, and the formal models of the specification. Paths match
../vectors: `vectors-0.N.py` makes `vectors-0.N.json`, `parts/run.sh` makes `parts/parts.json`, and so on. The
spec's section 14 says which script makes which vector.

| path | what |
| :- | :- |
| vectors.py, vectors-0.3.py to vectors-0.9.py | the main generators (python3, `cryptography`) |
| chain_toy.py | a toy model of the chain rule, used for the held sets in vectors-0.6 to vectors-0.9 |
| tree/, repair/, days/, parts/, dispute/, latelist/, seed/, card/, adminlog/, modroute/, f5f8/ | generators per topic |
| xwing/, mldsa/, ed25519/, door/, mention/, rebuild/ | cross-checks against Go, OpenSSL and Rust |
| tla/ | TLA+ model of the chain rule, the repair, the ban set, the grow and late member keys (TLC) |
| proverif/ | ProVerif model of late member keys |

Run a generator with `python3 -I <script>` from its folder, then compare its output with the file in ../vectors.
The cross-checks need Go 1.26.9 first on PATH and OpenSSL 3.5; the scripts that take a build lock read its path
from `BUILD_LOCK`. `ed25519/fetch.sh` fetches the third-party Ed25519 inputs (C2SP CCTV and ed25519-speccheck),
pinned by commit and sha256.

Both models are still growing. A bounded check is not a proof, and neither model has been reviewed from outside.
