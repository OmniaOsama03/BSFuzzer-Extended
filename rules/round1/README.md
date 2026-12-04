# Round 1 — Curated Bluetooth pairing requirements

**Status: pending independent review; no approved rules or final verdicts.**

The catalogue was constructed interactively using ChatGPT GPT-6.2, not a new automated generation run. The three prior pilots remain development provenance; their archive hashes are recorded in `catalogue.json`. The 72 requirements are not a claimed set of 72 distinct approved executable rules. The original ten pilot targets correspond to REQ-R1-001 through REQ-R1-010.

## Source grounding

All 72 anchors were matched to the cited repository clause and to a fresh `pdftotext` extraction of the archived Core 5.0 PDFs, normalizing whitespace and straight/curly quotation marks for the PDF comparison. Figure 2.3 (p2319), Figure 2.4 (p2321), Figure 2.6 (p2325), and Tables 3.4–3.7 (pp2340–2341, 2346–2347) were inspected visually where indicated. `spec.page` is the extracted clause starting page; `pdf_reference.printed_page` is the actual page of the source anchor. Supporting figures and tables can be on separate pages. These are source-grounding checks, not independent semantic verification. Applicable Core 5.0 errata and DUT version support must still be verified.

## Findings

- 72 semantic requirements (63 SMP, 9 LL), spanning 22 distinct cited clauses.
- 12 scoped executable drafts: five individual observed-field checks and seven synthetic logical-evidence checks.
- 60 requirements remain explicitly blocked; each has a concrete missing-evidence description.
- An audit of the archived historical SemFuzz file normalized 1,539 records with zero parser errors. A single identifiable Pairing Response containing the relevant field appeared in 68 records for each of the four response field checks; a single identifiable Pairing Failed with decoded reason appeared in 119 records. These counts are field-evidence availability, not independent verdict labels, unique faults, final experimental data, or coverage of Passkey campaigns.
- General and packet-specific key-distribution requirements can overlap; the catalogue marks overlap groups. Review these in Round 2 and do not count them as independent evaluation cases automatically.
- No additional paid generation calls; no automatic approval or release of the campaign gate.

## Files and verification

`catalogue.json` contains the full applicability, trigger, expected behavior, violation, evidence requirements, source anchor, source hash, PDF reference, and blocker (where applicable) for every requirement. `proposed/` contains only schema-valid, unapproved executable drafts. The normal `rules/approved/` directory is untouched.

Run `python -m scripts.review_stage42_round1` from the repository root for a read-only source and draft integrity audit. Run `python -m pytest -q tests/rule_proposal/test_stage42_round1.py` for source/contract checks and synthetic execution. The test-only approval fixtures never persist approval.

## Review index

| Requirement | Title | Core 5.0 reference | Draft status |
|---|---|---|---|
| REQ-R1-001 | Responder maximum key size | Vol 3, Part H, §3.5.2, p2343 | Observed field |
| REQ-R1-002 | Insufficient negotiated key size | Vol 3, Part H, §2.3.4, p2311 | Blocked |
| REQ-R1-003 | Secure Connections selection | Vol 3, Part H, §3.5.2, p2343 | Blocked |
| REQ-R1-004 | Responder public key exchange order | Vol 3, Part H, §2.3.5.6.1, p2318 | Synthetic logical evidence only |
| REQ-R1-005 | Passkey responder Confirm order | Vol 3, Part H, §2.3.5.6.3, p2321 | Synthetic logical evidence only |
| REQ-R1-006 | Passkey responder Random order | Vol 3, Part H, §2.3.5.6.3, p2321 | Synthetic logical evidence only |
| REQ-R1-007 | Twenty rounds before Stage 2 | Vol 3, Part H, §2.3.5.6.3, p2321 | Synthetic logical evidence only |
| REQ-R1-008 | Abort after responder Confirm mismatch | Vol 3, Part H, §2.3.5.6.3, p2322 | Blocked |
| REQ-R1-009 | Restart phase following pairing failure | Vol 3, Part H, §3.5.5, p2346 | Blocked |
| REQ-R1-010 | Initial encryption start without LTK | Vol 6, Part B, §5.1.3.1, p2665 | Blocked |
| REQ-R1-011 | Responder IO capability encoding | Vol 3, Part H, §3.5.2, p2342 | Observed field |
| REQ-R1-012 | Responder OOB data flag encoding | Vol 3, Part H, §3.5.2, p2342 | Observed field |
| REQ-R1-013 | Pairing Failed defined reason encoding | Vol 3, Part H, §3.5.5, p2346 | Observed field |
| REQ-R1-014 | Responder bonding flag encoding | Vol 3, Part H, §3.5.2, p2343 | Observed field |
| REQ-R1-015 | Responder MITM bit reflects request | Vol 3, Part H, §3.5.2, p2343 | Blocked |
| REQ-R1-016 | Responder SC support flag | Vol 3, Part H, §3.5.2, p2343 | Blocked |
| REQ-R1-017 | OOB flag reflects available peer authentication data | Vol 3, Part H, §2.3.3, p2311 | Blocked |
| REQ-R1-018 | Negotiated encryption key size equals smaller maximum | Vol 3, Part H, §2.3.4, p2311 | Blocked |
| REQ-R1-019 | Reduce generated key to agreed length | Vol 3, Part H, §2.3.4, p2311 | Blocked |
| REQ-R1-020 | Invalid SMP parameters handling | Vol 3, Part H, §2.3, p2308 | Blocked |
| REQ-R1-021 | Responder feature exchange ordering | Vol 3, Part H, §3.5.2, p2342 | Blocked |
| REQ-R1-022 | Just Works selection without MITM or OOB | Vol 3, Part H, §2.3.5.1, p2312 | Blocked |
| REQ-R1-023 | Keypress notifications only relevant to Passkey | Vol 3, Part H, §3.5.2, p2343 | Blocked |
| REQ-R1-024 | Just Works responder Confirm after public keys | Vol 3, Part H, §2.3.5.6.2, p2320 | Synthetic logical evidence only |
| REQ-R1-025 | Just Works responder Random order | Vol 3, Part H, §2.3.5.6.2, p2320 | Synthetic logical evidence only |
| REQ-R1-026 | Fresh Just Works authentication nonce | Vol 3, Part H, §2.3.5.6.2, p2319 | Blocked |
| REQ-R1-027 | No numeric confirmation display in Just Works | Vol 3, Part H, §2.3.5.6.2, p2320 | Blocked |
| REQ-R1-028 | New nonce selection each Passkey round | Vol 3, Part H, §2.3.5.6.3, p2321 | Blocked |
| REQ-R1-029 | Responder Passkey commitment computation | Vol 3, Part H, §2.3.5.6.3, p2321 | Blocked |
| REQ-R1-030 | Use final-round nonces for Stage 2 | Vol 3, Part H, §2.3.5.6.3, p2322 | Blocked |
| REQ-R1-031 | Responder DHKey Check order | Vol 3, Part H, §2.3.5.6.5, p2325 | Synthetic logical evidence only |
| REQ-R1-032 | Abort after failed initiator DHKey Check | Vol 3, Part H, §2.3.5.6.5, p2325 | Blocked |
| REQ-R1-033 | End current pairing on Pairing Failed | Vol 3, Part H, §3.5.5, p2346 | Blocked |
| REQ-R1-034 | Reserved SMP opcode ignored | Vol 3, Part H, §3.3, p2338 | Blocked |
| REQ-R1-035 | Reset timer on Security Request | Vol 3, Part H, §3.4, p2339 | Blocked |
| REQ-R1-036 | Start timer on Pairing Request | Vol 3, Part H, §3.4, p2339 | Blocked |
| REQ-R1-037 | Reset timer when SMP command queued | Vol 3, Part H, §3.4, p2339 | Blocked |
| REQ-R1-038 | Stop timer on pairing completion | Vol 3, Part H, §3.4, p2339 | Blocked |
| REQ-R1-039 | Fail procedure at SMP timeout | Vol 3, Part H, §3.4, p2339 | Blocked |
| REQ-R1-040 | No further SMP on timed-out link | Vol 3, Part H, §3.4, p2339 | Blocked |
| REQ-R1-041 | New physical link after SMP timeout | Vol 3, Part H, §3.4, p2339 | Blocked |
| REQ-R1-042 | Waiting interval after failed pairing | Vol 3, Part H, §2.3.6, p2326 | Blocked |
| REQ-R1-043 | Increase waiting interval after subsequent failures | Vol 3, Part H, §2.3.6, p2326 | Blocked |
| REQ-R1-044 | No new Security Request during pairing or encryption | Vol 3, Part H, §2.4.6, p2335 | Blocked |
| REQ-R1-045 | Security Request MITM capability prerequisite | Vol 3, Part H, §2.4.6, p2335 | Blocked |
| REQ-R1-046 | Check pairing request meets requested security | Vol 3, Part H, §2.4.6, p2335 | Blocked |
| REQ-R1-047 | Check existing security after non-Just Works request | Vol 3, Part H, §2.4.6, p2335 | Blocked |
| REQ-R1-048 | Responder cannot add initiator key distribution flags | Vol 3, Part H, §3.6.1, p2352 | Blocked |
| REQ-R1-049 | Responder cannot add responder key distribution flags | Vol 3, Part H, §3.6.1, p2352 | Blocked |
| REQ-R1-050 | SC EDIV and Rand zero and not distributed | Vol 3, Part H, §3.6.1, p2351 | Blocked |
| REQ-R1-051 | Identity key distribution command order | Vol 3, Part H, §3.6.1, p2351 | Blocked |
| REQ-R1-052 | Signing key uses Signing Information | Vol 3, Part H, §3.6.1, p2351 | Blocked |
| REQ-R1-053 | SC key distribution role order | Vol 3, Part H, §3.6.1, p2352 | Blocked |
| REQ-R1-054 | Do not send command for undistributed key | Vol 3, Part H, §3.6.1, p2352 | Blocked |
| REQ-R1-055 | SC encryption precedes key distribution | Vol 3, Part H, §2.4.3.2, p2332 | Blocked |
| REQ-R1-056 | Distributed keys inherit LTK security properties | Vol 3, Part H, §2.4.3.2, p2332 | Blocked |
| REQ-R1-057 | Validate identity address only after reconnection | Vol 3, Part H, §2.4.3.2, p2332 | Blocked |
| REQ-R1-058 | Identity Information requires generated-key encryption | Vol 3, Part H, §3.6.4, p2354 | Blocked |
| REQ-R1-059 | Identity Address Information requires generated-key encryption | Vol 3, Part H, §3.6.5, p2355 | Blocked |
| REQ-R1-060 | Identity address type matches public address | Vol 3, Part H, §3.6.5, p2355 | Blocked |
| REQ-R1-061 | Identity address type matches static random address | Vol 3, Part H, §3.6.5, p2355 | Blocked |
| REQ-R1-062 | Signing Information requires generated-key encryption | Vol 3, Part H, §3.6.6, p2356 | Blocked |
| REQ-R1-063 | Public key PDU only in Secure Connections | Vol 3, Part H, §3.5.6, p2348 | Blocked |
| REQ-R1-064 | DHKey Check PDU only in LE Secure Connections | Vol 3, Part H, §3.5.7, p2348 | Blocked |
| REQ-R1-065 | Missing LTK after encryption pause | Vol 6, Part B, §5.1.3.1, p2665 | Blocked |
| REQ-R1-066 | Encryption Response on supported encryption start | Vol 6, Part B, §5.1.3.1, p2665 | Blocked |
| REQ-R1-067 | Responder Start Encryption Request after key calculation | Vol 6, Part B, §5.1.3.1, p2666 | Blocked |
| REQ-R1-068 | Start Encryption Request unencrypted | Vol 6, Part B, §5.1.3.1, p2666 | Blocked |
| REQ-R1-069 | Responder Start Encryption Response encrypted | Vol 6, Part B, §5.1.3.1, p2666 | Blocked |
| REQ-R1-070 | Host notified of completed encryption | Vol 6, Part B, §5.1.3.1, p2666 | Blocked |
| REQ-R1-071 | Unexpected data channel PDU during encryption start | Vol 6, Part B, §5.1.3.1, p2666 | Blocked |
| REQ-R1-072 | Host MIC failure notification after unexpected encryption-start PDU | Vol 6, Part B, §5.1.3.1, p2666 | Blocked |

Round 2 must check the complete clause, surrounding exceptions and cited visual material for every retained rule, independently review the executable logic, resolve overlapping requirements, and approve only the appropriate subset. Rule correctness and independent evaluation-trace labeling are separate.
