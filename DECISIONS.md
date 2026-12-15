# Decisions

## D1: input is a file, not a live connection (Dec 15)
Collectors for each cloud need accounts and permissions. The checks and the report are the useful part, and they work on any inventory file.

## D2: date is an argument (Dec 15)
`--as-of` makes reports repeatable and testable. Reading the clock would change the output every day.

## D3: fingerprint is a label, never the secret (Dec 15)
Shared-credential detection needs a stable ID per credential. Collectors supply one. `discover` makes a 12 character SHA-256 prefix and never stores the value.

## D4: used after expiry is critical (Dec 15)
A credential that works after its expiry means expiry is not enforced, which breaks every other control built on rotation.

## D5: edges are tested (Dec 15)
59 days unused passes, 60 flags. 180 days old passes, 181 flags. Tests pin these so a change is deliberate.
