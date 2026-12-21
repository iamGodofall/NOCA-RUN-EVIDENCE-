# Evidence review checklist

Use this checklist when receiving a NOCA Run Evidence package. It is an operational aid, not a certification procedure.

## Before verification

- [ ] Preserve the received evidence package unchanged; work on a copy if inspection or transformation is needed.
- [ ] Obtain the verification public key through an authenticated channel.
- [ ] Obtain the expected SHA-256 fingerprint independently of the evidence package and the public-key file being checked.
- [ ] Record who supplied the package, when it was received, and the channel used. These are reviewer records, not trusted timestamps embedded in the package.
- [ ] Confirm that the package is permitted to be handled and retained; event payloads may contain prompts, tool output, identifiers, or other sensitive information.

## Verify

1. Run noca-evidence fingerprint --public-key verify-key.pem.
2. Compare the result with the independently obtained fingerprint.
3. Run noca-evidence verify --input run-evidence.json --public-key verify-key.pem --expected-fingerprint YOUR_TRUSTED_FINGERPRINT.
4. Record the verifier version, command, result, and any errors.
5. Retain the original package and public-key identity record according to policy.

## Interpret the result correctly

A successful verification supports integrity of the packaged event sequence and manifest relative to the trusted signing key. It does not prove that events are true, complete, truthful observations, or physical actions. It does not authenticate the NOCA source database or prove when the package was created.

Check the capture mode and its declared scope:

- **CLI pages:** completeness is not claimed. The operator may have omitted pages before signing.
- **SQLite snapshot:** completeness applies only to matching task rows visible in one read transaction. The source database itself is not authenticated by this package.

Do not use a successful result alone as evidence of policy compliance, task success, non-repudiation, or forensic chain of custody. Those require additional controls and independent review.
