# Runbook: VoWiFi callers never hear the AI receptionist hang up

Incident id: no-nat-fix. Replay it with `kamailio -A BUG_NO_NAT_FIX`. Decision: ADR-0004.

## You will hear
Handsets on Wi-Fi keep a call open after the AI receptionist has ended it.

## Confirm it from a capture
Open the call in sngrep (`sngrep -I call.pcap`) or Wireshark and look for this:
The INVITE carries Contact 10.20.30.40; the receptionist's BYE is sent to that private address and never reaches the handset's real port.

## Cause
The edge does not rewrite the Contact of requests from behind NAT.

## Fix
force_rport() on every request, and fix_nated_contact() on the first hop when the Contact or Via is private.

## Proof it stays fixed
Scenario `vowifi-nat` in `lab/suite.mjs` fails while BUG_NO_NAT_FIX is set. Last run caught it with: vowifi-nat.

## Roll back
The change is one block of `kamailio/kamailio.cfg`. Revert the commit, run `kamailio -c`, then `kamcmd cfg.reload` is not enough for route changes: restart the edge nodes one at a time behind the load balancer and run `npm test` against a staging node first.
