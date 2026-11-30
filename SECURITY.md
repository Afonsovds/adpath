# Security and responsible use

`adpath` reads JSON files. It never connects to a directory, never collects data and never sends
anything over the network. The explanations stay at the concept level on purpose: they say what a
relationship means, how it is detected and how to fix it, not how to exploit it.

- Practise on the synthetic domains from `adpath generate`.
- Only analyse real directory data if you own the environment or are explicitly authorised to review it.
- If you use it while studying for a certification, do so only in the lab environments provided for it.

## Reporting a problem in adpath

Open a private security advisory on this repository and include the input that triggers the problem and
the version (`adpath --version`).
