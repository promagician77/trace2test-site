# Runbook: Customers' unverified numbers are signed at attestation A

Incident id: always-a. Replay it with `kamailio -A BUG_ALWAYS_A`. Decision: ADR-0002.

## You will hear
Calls from a customer's own number, whose ownership was never checked, carry full attestation.

## Confirm it from a capture
Open the call in sngrep (`sngrep -I call.pcap`) or Wireshark and look for this:
The PASSporT for +12145550177 says attest A; Redis says that number is not verified.

## Cause
Attestation was hard-coded to A.

## Fix
A for our numbers and verified customer numbers, B for unverified customer numbers, C otherwise.

## Proof it stays fixed
Scenario `byo-attest-b` in `lab/suite.mjs` fails while BUG_ALWAYS_A is set. Last run caught it with: byo-attest-b, unknown-number-attest-c.

## Roll back
The change is one block of `kamailio/kamailio.cfg`. Revert the commit, run `kamailio -c`, then `kamcmd cfg.reload` is not enough for route changes: restart the edge nodes one at a time behind the load balancer and run `npm test` against a staging node first.
