# Why NOCA Run Evidence matters

## The problem

An agent execution log is useful operational data, but a copied JSON file is not independently tamper-evident. A reviewer needs a way to detect whether an exported event sequence or its signed summary changed after evidence was created.

NOCA Run Evidence adds a portable cryptographic envelope: preserve events and source context, hash each event into an ordered SHA-256 chain, sign the manifest with Ed25519, and let a reviewer verify offline with a public key and optional independently pinned fingerprint.

## What a reviewer can establish

With a correctly trusted key, successful verification establishes that the packaged event records match the hash chain, event order and count match the signed manifest, and the manifest signature verifies under the supplied Ed25519 public key. Fingerprint pinning additionally checks that the supplied key matches an independently trusted fingerprint.

This is useful for post-run review, incident triage, reproducibility records, controlled evaluations, internal audit preparation, and sharing agent-run artifacts between teams without a hosted verification service.

## What it cannot establish

A valid signature does not prove that an event happened, that an agent observation was truthful, that the source database was authentic, or that a collector did not omit records before signing.

The CLI-page adapter explicitly makes no completeness claim. SQLite completeness is limited to matching rows visible in one read transaction; it does not authenticate the database or prove earlier rows were not deleted.

The local development key is unencrypted PEM. Fingerprint pinning is not key rotation, revocation, identity proof, or hardware-backed custody. This experimental project is not a compliance certification or production forensic system.

## A practical workflow

**Operator:** export task events or capture the read-only SQLite snapshot; create the evidence package with a signing key held outside the untrusted agent process; share the package and public key through appropriate channels.

**Reviewer:** obtain the expected public-key fingerprint independently, verify offline with the expected-fingerprint option, and retain the package, key identity record, and review notes under the organisation's retention policy.

**System owner:** protect the collector and signing boundary, restrict signing authority, and add controlled key custody, trusted timestamps, key lifecycle management, retention controls, and authenticated source capture before making stronger assurance claims.

## Why this is an independent companion

This project explores portable verification of exported event evidence. It does not change NOCA event semantics, task lifecycle, agent execution, or authorization. It is independently maintained and is not an official NVIDIA product or endorsement. Check upstream contribution policy before proposing integration work.
