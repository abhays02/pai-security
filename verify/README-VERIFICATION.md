# PAI Security report verification

This offline verification utility uses Node's built-in Ed25519 verification. No private key, paid service, software dependency or network access is required. Obtain a **trusted SPKI public-key PEM** and its SHA-256 fingerprint independently through an authenticated release/trust channel. Never trust a public key or fingerprint included with an untrusted report. The key ID is SHA-256 of DER-encoded SPKI bytes.

## Verify an archived report

    node report-verification.cjs report.json trusted-key.pem <trusted-64-hex-fingerprint> --archive

Successful verification establishes signing-key identity and integrity of the summary only. It does not establish report freshness or request correlation.

## Verify a current response

    node report-verification.cjs report.json trusted-key.pem <trusted-64-hex-fingerprint> --nonce <expected-32-hex-nonce>

Use the client-generated random nonce retained from the original request, not a nonce copied from the response. The report must remain within its signed 120-second validity window, and its timestamp must not be in the future. The utility does not provide stateful replay protection. Old reports can retain a valid archive signature but are not current. The caller must manage outstanding requests and consumed responses if replay prevention is needed.

Either command exits 0 on verification success and 1 on rejection. The explicit mode, independently trusted key and fingerprint are mandatory. An accidentally supplied private PEM is rejected. No arbitrary metadata, private prompts or source file contents are printed or transmitted.

The signature only attests that the trusted signing key signed a fixed summary. Client-provided signals can be inaccurate; a signature is not a malware verdict, AI-generated image authenticity finding, or proof of original pixels. No online revocation or historical key-validity check is performed. Trust policy must be updated via the authenticated release channel when a signing key rotates or is revoked.

Programmatic entry points:
- `verifyArchivedReport(envelope,keyObject,pin)`
- `verifyCurrentReport(envelope,keyObject,pin,{expectedNonce,now?,maxAgeMs?})`

Synthetic tests (temporary generated test keys only):

    node --test test-verification-only.cjs
