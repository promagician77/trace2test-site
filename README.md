# Larkspur Mobile edge lab: every failed call becomes a test

Static page; deploy this folder as is (`vercel deploy`). `vercel.json` sets the headers; there is no build step.

## What is on the page
- **Failed calls**: 8 planted incidents, each with the ladder read from its capture, the failing checks, the config change, a runbook and an ADR.
- **Regression suite**: 23 SIPp scenarios through Kamailio, with captures and the caller XML.
- **Caller trust**: Identity headers from the captures, verified again in the browser with WebCrypto, and three ways to break them.
- **Mutation run**: every routing statement deleted in turn, and which call noticed.
- **Agent workflow**: AGENTS.md, the incident skill, the gate, the ADRs.

## Measured
- 23 of 23 SIPp scenarios pass through Kamailio 5.7.4, with Redis 7.0.15 for number lookups and a STIR/SHAKEN signer, verifier and CNAM dip beside it: on-net routing, carrier failover on 503 and on a silent trunk, busy kept final, CANCEL while ringing, a NAT'd VoWiFi handset, E911 with failover inside the E911 set, attestation A, B and C, pre-loaded Route and forged Identity headers stripped, inbound verstat Passed, Failed and No-TN-Validation, CNAM cache with no stale names, 404 for numbers not ours and for stray BYEs, 405 for MESSAGE, 483 at the hop limit.
- 8 of 8 planted incidents make their guarding scenario fail; each is replayed with kamailio -A BUG_*.
- 15 of 15 STIR/SHAKEN checks: a fresh signature verifies; another callee, another caller ID, 61 s of age, an edited payload, another provider's key, a self-signed certificate claiming our SPC, alg none and a mismatched info parameter all fail.
- kamailio -c accepts the production config and all 8 bug builds (10 of 10 config checks).
- The capture reader used by this page agrees with tcpdump 4.99.4 on all 23 captures.
- Mutation run: deleting one routing statement at a time, 57 of 73 deletions make a scenario fail (2 of them only when the same Kamailio worker takes the next call); two happy-path calls catch 18.
- Silent-trunk failover took 1.49 s in the last run (trunk timer 1.5 s).
- Tests: 79 of 79 checks (npm test). Tools: SIPp 3.7.2, Node 22.23.5.
- Browser: 17 of 17 checks; axe 4.14.1: 0 violations in 24 views.

## Not measured
- Media. Signaling only: no RTP was sent, no codec was negotiated beyond the SDP offer and answer, nothing was transcoded (G.711, G.729, AMR-WB, EVS).
- Load and scale. One call at a time; no calls-per-second, concurrency or failover-under-load figures.
- IMS. No P-CSCF, I-CSCF, S-CSCF or HSS here; the VoWiFi case is a SIP handset behind NAT, not an ePDG path.
- Real trust infrastructure. The STI-CA, the certificates, the SPC codes, the carriers, the E911 provider and the CNAM source are fictional stand-ins; x5u certificates are served locally.
- Latency of live audio to an AI agent.
- Production shape. Kamailio calls the signer, verifier and CNAM dip with a blocking HTTP request; production would use an asynchronous call or an in-process signer, and a CNAM timeout below one second.

## Files
- `index.html`, `app.css`, `js/app.mjs`; `engine/` holds the PASSporT and pcap code the page runs.
- `files/`: kamailio.cfg, dispatcher.list, the captures, SIPp caller XML, AGENTS.md, CLAUDE.md, the skill, ADRs and runbooks.
- `fonts/`: Hubot Sans, Mona Sans and Space Mono, self-hosted under the SIL Open Font License (licences included).
- `vercel.json`: security headers including a Content-Security-Policy and `noindex`.

Larkspur Mobile, its numbers, carriers, certificates and incidents are fictional.

Prepared by Santiago
