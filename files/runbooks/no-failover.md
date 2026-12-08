# Runbook: Carrier A maintenance: calls fail instead of moving to carrier B

Incident id: no-failover. Replay it with `kamailio -A BUG_NO_FAILOVER`. Decision: ADR-0001.

## You will hear
During carrier A maintenance, outbound calls fail with 500 while carrier B sits idle.

## Confirm it from a capture
Open the call in sngrep (`sngrep -I call.pcap`) or Wireshark and look for this:
Carrier A answers the INVITE with 503; the edge sends the caller a 500 and carrier B never sees an INVITE.

## Cause
The failure route returns before it asks the dispatcher for the next trunk.

## Fix
On a timeout, 408 or 5xx, take the next destination in the carrier set and relay again.

## Proof it stays fixed
Scenarios `failover-503`, `failover-timeout` in `lab/suite.mjs` fail while BUG_NO_FAILOVER is set. Last run caught it with: failover-503, failover-timeout.

## Roll back
The change is one block of `kamailio/kamailio.cfg`. Revert the commit, run `kamailio -c`, then `kamcmd cfg.reload` is not enough for route changes: restart the edge nodes one at a time behind the load balancer and run `npm test` against a staging node first.
