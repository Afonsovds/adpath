# adpath

**Find and explain attack paths in an Active Directory graph.** A small, educational take on the
idea behind BloodHound, built on synthetic data so you can practise safely.

[![CI](https://github.com/Afonsovds/adpath/actions/workflows/ci.yml/badge.svg)](https://github.com/Afonsovds/adpath/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)

Active Directory breaches rarely come from one big hole. They come from a chain of small,
legitimate-looking relationships: a user in a group, the group is admin on a server, a domain admin
once logged on to that server. `adpath` models those relationships as a graph and answers three
questions:

1. **Which users can reach Domain Admin, and how?** (shortest attack path, hop by hop)
2. **Which few relationships do most of the damage?** (choke points)
3. **What is the smallest set of changes that closes every path?** (a minimum cut, computed exactly)

Every hop is explained in plain language, mapped to a MITRE ATT&CK technique, and comes with how to
**detect** it and how to **fix** it. That makes it a study aid as much as a tool: new to AD? Start
with [docs/AD_PRIMER.md](docs/AD_PRIMER.md).

It is pure Python (standard library only). It reads JSON files and never connects to a directory.

## Quick start

```bash
git clone https://github.com/Afonsovds/adpath.git
cd adpath
python -m pip install -e .

adpath generate -o corp.json --size medium --seed 7   # a synthetic company with planted mistakes
adpath analyze corp.json                              # exposure, choke points, fix plan
adpath paths corp.json -v                             # attack paths from the compromised accounts
adpath edges GenericAll                               # learn what a relationship means
```

Other useful options: `analyze -f markdown -o report.md`, `analyze -f json`, `paths --from NAME --to NAME`,
and `analyze --fail-on-exposed` (exit status 1 if anyone can reach a high-value target, for CI).

## What the output looks like

```text
$ adpath analyze corp.json
Domain: CORP.LOCAL
Users analysed: 22 (enabled, not already privileged)
Exposed users: 7 (31.8%) can reach a high-value target

Attack paths from owned accounts:
  [1] NALMEIDA@CORP.LOCAL -> ADM-IDIAS@CORP.LOCAL
    4 nodes, 3 hops, cost 2
      1. NALMEIDA@CORP.LOCAL --[MemberOf]--> SERVER ADMINS@CORP.LOCAL
      2. SERVER ADMINS@CORP.LOCAL --[AdminTo]--> SRV02.CORP.LOCAL
           ATT&CK: T1021.002 Remote Services: SMB/Windows Admin Shares
      3. SRV02.CORP.LOCAL --[HasSession]--> ADM-IDIAS@CORP.LOCAL
           ATT&CK: T1003.001 OS Credential Dumping: LSASS Memory

Fix plan (the smallest set of changes that closes every path):
  1. Stop ADM-IDIAS@CORP.LOCAL from logging on to SRV02.CORP.LOCAL (use a dedicated admin workstation) ...
     exposed users: 7 -> 2
  2. Remove the Reset Password right that IT HELPDESK@CORP.LOCAL holds over ADM-IDIAS@CORP.LOCAL.
     exposed users: 2 -> 0
```

Two edits fix all seven exposed users. That is the point of the minimum-cut plan: it finds the
changes that matter instead of listing every symptom.

## The synthetic domain

`adpath generate` builds a company that follows a sensible tiered design, so with
`--misconfigs 0` there is **no** attack path at all. It then plants classic mistakes one at a time:

| # | Planted mistake | Why it is dangerous |
|---|---|---|
| 1 | A domain admin has a session on a server that server admins manage | Admin of the server can steal the admin's credentials |
| 2 | A department group is nested inside Server Admins | Every member silently becomes a server admin |
| 3 | Helpdesk can reset a domain admin's password | Helpdesk (and anyone who compromises it) becomes domain admin |
| 4 | A service account can delegate to the domain controller | Compromising it leads to the DC |
| 5 | A department group has WriteDacl on the domain object | It can grant itself replication rights |
| 6 | A domain admin has a session on a workstation helpdesk manages | Same credential theft as #1, one tier lower |

The same seed always gives the same domain. A disabled former admin is included on purpose: disabled
accounts cannot be used, so it must never appear in a path.

## How it works

- **Graph.** Nodes are users, groups, computers and the domain. An edge `A -[Type]-> B` means
  "controlling A lets you gain control of B". There are 13 edge types (see `adpath edges`).
- **Cost.** Group membership is free (nothing to do). Every other edge is one action for the attacker.
  Paths are ranked by cost, then by length.
- **Shortest paths.** One reverse Dijkstra from all high-value targets gives the best route from every
  node at once.
- **Fix plan.** Remove the fewest edges that disconnect every user from every target: a max-flow /
  min-cut problem (Edmonds-Karp). Among equally small cuts it picks the one closest to the target, so
  it removes the dangerous right rather than one person's access to it.

See [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md) for details and the JSON format.

## Limitations

This is a simplified model for learning, not a replacement for BloodHound or a real assessment:

- It does not collect data from a real directory.
- It models 13 relationship types. Group Policy, ACL inheritance, trusts, AD CS and Kerberoasting
  (a property of an account, not an edge) are not modelled.
- Costs are unit costs; real difficulty and noise vary.
- Paths show what the *graph* allows, not what a given environment's defences would stop.

## Responsible use

Use it on the synthetic domains it generates or on data you are authorised to analyse. See
[SECURITY.md](SECURITY.md).

## Development

```bash
python -m unittest discover -s tests -v
```

The project was written test-first (73 tests). The tests include invariants that would catch a wrong
model: a clean domain has zero exposure, more misconfigurations never reduce exposure, and removing the
computed cut really disconnects every user.

```
src/adpath/
  edges.py        the 13 edge types: meaning, ATT&CK, detection, mitigation
  models.py       Node, Edge, Graph
  graph_io.py     JSON reading, writing and validation
  pathfinding.py  reverse Dijkstra and path reconstruction
  analysis.py     exposure, choke points, minimum cut, fix plan
  generator.py    deterministic synthetic domains
  reporters.py    text, JSON and Markdown reports
  cli.py          command line interface
```

## License

MIT
