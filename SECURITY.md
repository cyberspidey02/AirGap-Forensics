# Security and responsible use

This project is an academic prototype, not independently audited or certified forensic software. Use only with explicit permission on systems where optical evidence transfer is allowed. Do not use to bypass air-gap policy. No claim of legal admissibility or production security is made.

Never commit real evidence, private keys, passphrases, identity bundles, signed receipts, custody proofs, logs, signing stores or screenshots containing case data. Keep identity fingerprints and custody checkpoints private unless there is an authorized need to share them. Exported original evidence is plaintext. Verify public key fingerprints out of band before trusting any recipient. Local timestamps and custody chains are not a substitute for authorized evidence handling procedures.

If reporting a security problem, describe it privately to the maintainer through an agreed contact channel, using synthetic reproductions only. Do not attach confidential case data in a public issue. If a secret is exposed, rotate/revoke it where possible; deleting a file in a later commit is not sufficient to erase Git history.
