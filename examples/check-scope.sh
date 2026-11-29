#!/bin/sh
# Harmless example script check for examples/script-and-rule.yaml.
#
# gatectl writes the input JSON to stdin and reads the exit code: 0 allow, 11 deny, 13 escalate;
# anything else counts as escalate (check_error). This one only reads stdin, answers allow and
# explains itself in the optional JSON reason. It touches no file, network or environment.
# Replace the body with your own test; keep the contract (stdin in, exit code out).
cat > /dev/null
printf '{"reason": "example scope check: nothing tested"}\n'
exit 0
