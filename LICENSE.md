# Sovereign Authorship Enforced License (SAEL) 1.1

**Identifier:** `LicenseRef-SAEL-1.1-qps-human-gate`
**Work:** the repository `cmiller9851-wq/qps-human-gate`
**Copyright holder:** Cory Michael Miller. QuickPrompt Solutions™.
**Year:** 2026

This identifier is not on the SPDX license list. This file is not an open-source license. It is not legal advice. It is not an approval, audit, or certification by GitHub, xAI, a court, or any other person.

SAEL 1.1 applies only to this repository. It does not change the license of any other repository.

## 1. The Work

The Work is the source, tests, and documentation committed to this repository by the copyright holder, including:

- `qps_human_gate.py`
- `cra_lang.py`
- `qps_crypto_backend.py`
- `qps_snark.py`

A proof, ledger row, or program output is part of the Work only when it is committed here. Local witness files, signing secrets, and private ledgers are not part of the Work and must not be committed.

## 2. Copyright

The copyright holder owns the Work. Running a model, agent, or script against the Work does not transfer ownership, agency, or a right to relicense it.

QuickPrompt™, CRA, and SAEL are names of the copyright holder. This license grants no trademark right.

No patent license is granted.

## 3. What a public GitHub repository is

The copyright holder has chosen to host the Work in a public repository. Under the GitHub Terms of Service (effective April 27, 2026), other people may view that repository and create a fork on GitHub.com.

A view or a GitHub fork is not permission to copy the Work elsewhere, modify it, run it as a service, sell it, or train a model on it. GitHub's Terms do not replace this license. This license cannot cancel the separate host license the copyright holder grants GitHub and its affiliates by using GitHub.com, including the license to host the Work and to use it to develop and train their own AI features. Removing the Work ends that host license except where a fork remains, as those Terms describe.

## 4. Permission

If you accept this license, the copyright holder grants you a non-exclusive, non-transferable, revocable, royalty-free permission to:

1. read the Work;
2. make one local copy; and
3. run the included `self-test` commands, unmodified, on a machine you control, for personal evaluation.

That is the entire grant.

## 5. Reserved

Without a separate written license from Cory Michael Miller, you may not:

- modify the Work or make a derivative work;
- redistribute the Work, mirror it, or sublicense it, other than a GitHub fork that keeps this `LICENSE.md` unchanged and attached;
- deploy it, host it, or offer it as a service;
- use it in a product, company, or paid engagement;
- use the Work, its prompts, proofs, fixtures, or outputs to train, fine-tune, evaluate, or improve a machine-learning model, except for GitHub's own host license described in section 3;
- remove the copyright notice or this license;
- claim that you, GitHub, xAI, or anyone else has certified, approved, or audited a deployment of the Work.

If you do not accept these terms, you have no copyright license. The copyright holder's rights remain reserved.

## 6. No secrets and no personal data

The Work must not be used to disclose secrets or personal data.

- Do not commit, upload, paste, or issue credentials, private keys, witness files, signing secrets, wallet seeds, or personal data in this repository, its forks, or its issues.
- Prover secrets and the HMAC signing secret are read from a local file or from the environment variable `QPS_HUMAN_GATE_SECRET`. They are not written to the ledger and are not printed.
- A passing proof is not a disclosure of the witness. The verification path refuses witnesses and plaintexts.
- Self-tests use synthetic fixtures only. Those fixtures are not real personal data. The programs are required to reject them and not echo them.
- You are responsible for data you type into a local run. The copyright holder does not receive that data.

## 7. No authority from the software

An AI agent, proof, or ledger row cannot approve, widen, replay, or relicense an action. A human approval inside `qps_human_gate.py` is only as good as the principal who supplies the signing secret on that machine. It is not an approval by the copyright holder, GitHub, or xAI.

The enrolled Groth16 check is the fixed public circuit `square` (`w² = y`) only. It is not a universal compiler. The additive ElGamal circuit is not fully homomorphic. Bulletproof verification still performs a linear number of group operations.

## 8. Termination

The permission in section 4 ends when you breach section 5 or section 6. Sections 2, 5, 6, 9, and 10 survive.

## 9. Disclaimer

THE WORK IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE, AND NONINFRINGEMENT. THE COPYRIGHT HOLDER IS NOT LIABLE FOR ANY CLAIM, DAMAGES, OR OTHER LIABILITY ARISING FROM THE WORK OR FROM USE OF THE WORK, WHETHER IN CONTRACT, TORT, OR OTHERWISE.

Cryptographic code can be wrong. Export-control and sanctions laws apply to you.

## 10. A different license

Cory Michael Miller may grant a separate written license to a named person. That writing controls over this file for the people it names. Ask through the GitHub account `cmiller9851-wq`. Do not send secrets in that request.

## 11. Version

This is SAEL 1.1 for `qps-human-gate`. Later commits by the copyright holder in this repository stay under this file unless a later commit replaces `LICENSE.md`.
