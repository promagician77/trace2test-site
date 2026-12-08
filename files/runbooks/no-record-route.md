# Runbook: Calls never end at the edge: BYE answered 404

Incident id: no-record-route. Replay it with `kamailio -A BUG_NO_RR`. Decision: ADR-0004.

## You will hear
Calls connect, but hang-ups fail and call records stay open.

## Confirm it from a capture
Open the call in sngrep (`sngrep -I call.pcap`) or Wireshark and look for this:
The 200 OK carries no Record-Route; the ACK and BYE reach the edge without a Route header and get 404.

## Cause
record_route() was dropped from the initial INVITE path.

## Fix
Record-Route every initial INVITE so in-dialog requests come back through the edge.

## Proof it stays fixed
Scenario `onnet` in `lab/suite.mjs` fails while BUG_NO_RR is set. Last run caught it with: offnet-signed, onnet, failover-503, vowifi-nat, e911, e911-failover, byo-attest-b, byo-verified-attest-a, caller-identity-stripped, unknown-number-attest-c, failover-timeout, inbound-verified, inbound-tampered, inbound-unsigned, inbound-cnam-dip, inbound-no-name, preloaded-route.

## Roll back
The change is one block of `kamailio/kamailio.cfg`. Revert the commit, run `kamailio -c`, then `kamcmd cfg.reload` is not enough for route changes: restart the edge nodes one at a time behind the load balancer and run `npm test` against a staging node first.
