# Runbook: During an E911 trunk outage, a 911 call lands on a carrier

Incident id: e911-fallthrough. Replay it with `kamailio -A BUG_E911_FALLTHROUGH`. Decision: ADR-0003.

## You will hear
A 911 test call during an E911 trunk outage reached an ordinary carrier, which cannot route to a PSAP.

## Confirm it from a capture
Open the call in sngrep (`sngrep -I call.pcap`) or Wireshark and look for this:
E911 trunk A answers 503; the next INVITE for 911 goes to carrier A instead of E911 trunk B.

## Cause
A "retry on any trunk" hotfix in the E911 failure route picks from the carrier set.

## Fix
E911 failover stays inside the E911 route set.

## Proof it stays fixed
Scenario `e911-failover` in `lab/suite.mjs` fails while BUG_E911_FALLTHROUGH is set. Last run caught it with: e911-failover.

## Roll back
The change is one block of `kamailio/kamailio.cfg`. Revert the commit, run `kamailio -c`, then `kamcmd cfg.reload` is not enough for route changes: restart the edge nodes one at a time behind the load balancer and run `npm test` against a staging node first.
