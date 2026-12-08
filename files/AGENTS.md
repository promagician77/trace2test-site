# AGENTS.md: rules for coding agents in this repo

Claude Code, Cursor and Codex all read this file. A human owns every merge.

## What this repo is
The edge routing for a fictional mobile network (Larkspur Mobile): `kamailio/kamailio.cfg`,
the STIR/SHAKEN signer and verifier in `engine/` and `services/`, and the SIPp regression suite
in `lab/`. Everything runs locally: `npm test` starts Redis, Kamailio, the side services and
tcpdump, then places real SIP calls with SIPp.

## The loop for any routing change or production fix
1. Reproduce first. Get the failing call into a capture (`results/pcaps/` or a customer pcap) and
   read it as a ladder (sngrep, or the Failed calls tab of the page).
2. Plant the bug. Add a `#!ifdef BUG_<NAME>` block to `kamailio.cfg` that recreates the faulty
   behaviour, and an entry in `lab/incidents.mjs`.
3. Write the guard. Add or extend a scenario in `lab/suite.mjs` that fails with the bug and passes
   without it. `npm test` proves both.
4. Fix in the production path, outside the `#!ifdef` block.
5. Record it: a runbook (`npm run build` regenerates `docs/runbooks/` from the incident) and, if
   a decision was made, an ADR in `docs/adr/`.
6. Run `npm run gate`. Paste its output into the PR description.

## Hard rules
- One concern per change. Small, reversible diffs.
- Never weaken an assertion to make a test pass. If a check is wrong, say so in the PR and change
  it in its own commit.
- Never edit `results/` by hand. Every number on the page comes from a run.
- E911 routing, attestation logic and certificate handling need a human reviewer, always.
- No real credentials anywhere: `pki/` is a fictional test PKI. Real SPC tokens, STI certificates,
  carrier IPs and trunk credentials live in the secret store, never in the repo or a prompt.
- Do not paste customer pcaps into an external tool or model. Strip them to SIP headers first and
  replace subscriber numbers.
- If the gate's mutation score drops, the change needs a new scenario, not a lower threshold.

## Commands
- `npm test`: unit checks, `kamailio -c`, every SIPp scenario, every planted incident (about 3 minutes)
- `npm run mutants`: deletes each routing statement in turn and reruns the suite (most of an hour; run it before merging routing changes)
- `npm run gate`: what CI runs before a merge
- `npm run build`: rebuilds the page and the runbooks from `results/`
