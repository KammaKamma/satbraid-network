# Three relays, one fails

```bash
examples/02-three-relays/run.sh
```

A publish must be accepted by two of three relays. One relay is stopped: the offer is still found and
publishing still works. Asking for all three then fails with an error instead of a false success.

Several relays make an offer harder to suppress. They do not make it more trustworthy: one person can
run all of them.
