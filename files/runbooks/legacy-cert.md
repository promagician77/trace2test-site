# Runbook: After the move off the legacy platform, calls still carry its certificate

Incident id: legacy-cert. Replay it with `kamailio -A BUG_LEGACY_CERT`. Decision: ADR-0002.

## You will hear
Calls from Larkspur numbers are signed with the legacy voice platform's certificate (SPC 319D).

## Confirm it from a capture
Open the call in sngrep (`sngrep -I call.pcap`) or Wireshark and look for this:
The Identity header points to the 319D certificate; it verifies, but the FCC requires our own (742K).

## Cause
The signer was still configured with the legacy platform's certificate.

## Fix
Sign every call with the certificate issued against our own SPC token.

## Proof it stays fixed
Scenarios `offnet-signed`, `byo-attest-b` in `lab/suite.mjs` fail while BUG_LEGACY_CERT is set. Last run caught it with: offnet-signed, byo-attest-b, byo-verified-attest-a, caller-identity-stripped, unknown-number-attest-c.

## Roll back
The change is one block of `kamailio/kamailio.cfg`. Revert the commit, run `kamailio -c`, then `kamcmd cfg.reload` is not enough for route changes: restart the edge nodes one at a time behind the load balancer and run `npm test` against a staging node first.
