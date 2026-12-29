# qps-human-gate

Source-available human-authority stack for QuickPrompt. Python 3 standard library only. No network calls.

Copyright (c) 2026 Cory Michael Miller. QuickPrompt Solutions™.
License: [LICENSE.md](LICENSE.md) (SAEL 1.1). Not an open-source license. Not a GitHub or xAI approval.

## What is in this repository

| File | Role |
|---|---|
| `qps_human_gate.py` | Propose, human HMAC approval, authorize, reconcile. Append-only hash-chained ledger. |
| `cra_lang.py` | Privacy-typed intent language. Sealed values leave the process only as SHA-256 and length. |
| `qps_crypto_backend.py` | Enrolled checks: Schnorr, Pedersen opening, Bulletproof range, additive ElGamal, Groth16 `square`. |
| `qps_snark.py` | BN254 Groth16 for one circuit: knowledge of `w` with `w² = y`. |

## What this is not

- Not fully homomorphic. Ciphertext-ciphertext multiplication is rejected. `fhe_full` is false.
- Not a universal SNARK compiler. The only enrolled circuit is `square`.
- Not a certification. A self-test pass is not a legal clearance.
- Not a place for secrets or personal data.

## Secrets stay off the page

The signing secret is `QPS_HUMAN_GATE_SECRET` or a local `--secret`. Prover secrets and witnesses are local files. None of these are written into the ledger, printed, or stored in this repository.

Do not open an issue, pull request, or commit that contains a credential, witness, seed, or personal data.

Self-tests use synthetic fixtures (`person@example.com`, a 555 number, a dummy number shape, a Luhn test number). The programs reject those fixtures and do not echo them. They are not real customer data.

## Run the tests

```sh
python3 qps_human_gate.py self-test
python3 cra_lang.py self-test
python3 qps_crypto_backend.py self-test
```

The crypto self-test is slow. It does real group operations and pairings.
