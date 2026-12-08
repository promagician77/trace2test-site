---
name: sip-incident
description: Turn a failed call (a SIP trace or pcap) into a planted bug, a failing SIPp scenario, a fix, a runbook and, when a decision was made, an ADR. Use when someone reports a call that failed, dropped, routed wrongly or was signed wrongly.
---

# From a failed call to a regression test

## 1. Read the capture before touching config
- Open the pcap with `sngrep -I <file>` or `tshark -r <file> -Y sip`. List every request and
  response in order with source and destination ports.
- Answer in one line each: which hop sent the first unexpected message, which header carried the
  wrong value, and what the edge did next.
- Do not guess from logs alone. If there is no capture, reproduce the call with the closest
  scenario in `lab/suite.mjs` and capture that.

## 2. Plant the bug
- Add `#!ifdef BUG_<NAME>` to `kamailio/kamailio.cfg` so the lab behaves the way production did.
- Add the incident to `lab/incidents.mjs`: symptom (what the user saw), evidence (what the trace
  shows), cause, fix, the guarding scenario ids, the ADR.

## 3. Make it fail first
- Extend `lab/suite.mjs` until a scenario fails with the define and passes without it.
- Prefer checks on what the caller or callee receives (a header, a final status, a BYE that
  arrives) over checks on internal state.
- Run `npm test`. The incident suite must report the new define as caught.

## 4. Fix, then prove the fix is necessary
- Change the production path. Keep the diff to the lines that matter.
- Run `npm run mutants -- <line>` on the lines you added: deleting any of them must fail a scenario.

## 5. Leave a trail
- `npm run build` writes the runbook. Read it as if you were on call at 3 a.m.; fix the incident
  text if it does not tell you what to look for in the trace.
- Write an ADR when the fix chose between options (for example which codes trigger failover).

## Stop and ask a human when
- the change touches E911 routing, attestation or certificates;
- the only way to pass is to change an existing assertion;
- the capture contains subscriber data that would leave this machine.
