# Runbook: A busy callee is rung again through carrier B

Incident id: failover-all. Replay it with `kamailio -A BUG_FAILOVER_ALL`. Decision: ADR-0001.

## You will hear
Callers who get a busy signal are connected to the same person through another carrier seconds later.

## Confirm it from a capture
Open the call in sngrep (`sngrep -I call.pcap`) or Wireshark and look for this:
Carrier A answers 486 Busy Here; the edge sends a new INVITE to carrier B instead of passing the 486 back.

## Cause
The failover condition matches every 3xx to 6xx answer, including final answers from the callee.

## Fix
Fail over only when the network failed: timeout, 408 or 5xx. 4xx and 6xx from the callee are final.

## Proof it stays fixed
Scenario `busy-is-final` in `lab/suite.mjs` fails while BUG_FAILOVER_ALL is set. Last run caught it with: busy-is-final.

## Roll back
The change is one block of `kamailio/kamailio.cfg`. Revert the commit, run `kamailio -c`, then `kamcmd cfg.reload` is not enough for route changes: restart the edge nodes one at a time behind the load balancer and run `npm test` against a staging node first.
