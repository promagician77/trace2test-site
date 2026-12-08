# Runbook: Calls between two Larkspur numbers are billed by a carrier

Incident id: no-onnet. Replay it with `kamailio -A BUG_NO_ONNET`. Decision: ADR-0004.

## You will hear
Calls from Larkspur subscribers to Larkspur AI receptionists show up on carrier A invoices.

## Confirm it from a capture
Open the call in sngrep (`sngrep -I call.pcap`) or Wireshark and look for this:
The INVITE for +12145550111 leaves through carrier A, then comes back.

## Cause
Off-net routing runs before the number lookup in Redis.

## Fix
Look the called number up in Redis first; a Larkspur number goes straight to its media server.

## Proof it stays fixed
Scenarios `onnet`, `vowifi-nat` in `lab/suite.mjs` fail while BUG_NO_ONNET is set. Last run caught it with: onnet, vowifi-nat.

## Roll back
The change is one block of `kamailio/kamailio.cfg`. Revert the commit, run `kamailio -c`, then `kamcmd cfg.reload` is not enough for route changes: restart the edge nodes one at a time behind the load balancer and run `npm test` against a staging node first.
