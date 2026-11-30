# How adpath works

## Data model

A graph of **nodes** (`User`, `Group`, `Computer`, `Domain`) and typed **edges**. An edge
`source -[Type]-> target` means: *if an attacker controls the source, this relationship lets them gain
control of, or privileges over, the target*. The 13 types live in `edges.py`, each with a plain-language
meaning, an ATT&CK technique, detection advice and a remediation template. `adpath edges` prints them.

Node flags: `high_value` (a target), `owned` (an account the attacker already controls) and `enabled`
(disabled accounts can never be used as stepping stones).

## JSON format

```json
{
  "meta": {"domain": "CORP.LOCAL", "seed": 1},
  "nodes": [
    {"id": "ANA@CORP.LOCAL", "type": "User", "owned": true},
    {"id": "SERVER ADMINS@CORP.LOCAL", "type": "Group"},
    {"id": "DOMAIN ADMINS@CORP.LOCAL", "type": "Group", "high_value": true}
  ],
  "edges": [
    {"source": "ANA@CORP.LOCAL", "target": "SERVER ADMINS@CORP.LOCAL", "type": "MemberOf"},
    {"source": "SERVER ADMINS@CORP.LOCAL", "target": "DOMAIN ADMINS@CORP.LOCAL", "type": "GenericAll"}
  ]
}
```

`high_value`, `owned` and `enabled` are optional (default false, false, true). Loading validates node
types, edge types and that every edge refers to a known node, and reports the first problem found.

## Shortest paths

Edge costs: `MemberOf` costs 0 and every other edge costs 1. Paths are ordered by cost, then by hop
count. Rather than one search per user, `distances_to_targets` runs a single **reverse Dijkstra** from
all targets at once. It stores for every node the best cost and the next edge to take, and a path is just
following those edges. A path stops at the first high-value node it reaches, and disabled accounts are
never entered.

## Exposure and choke points

An **exposed** user is an enabled, non-privileged user with a path to any target. A **choke point** is an
edge on the best path of many exposed users, counted by walking each user's path.

## The fix plan: a minimum cut

The goal is the fewest changes that leave no user with a path. This is exactly the classic
**minimum cut** problem:

1. Build a flow network: a super-source feeding every exposed-candidate user, a super-sink fed by every
   target, and every graph edge with capacity 1. Edges that start at a target (a path has ended) or touch
   a disabled account are left out.
2. Compute the maximum flow with Edmonds-Karp. By the max-flow/min-cut theorem its value equals the size
   of the smallest cut.
3. Many cuts can have the same size. Take the set of nodes that can still reach the sink in the residual
   graph; the cut edges are those entering that set. This is the cut **closest to the targets**, so it
   removes a dangerous right (for example `GenericAll` on a privileged group) rather than one person's
   access to it.
4. Order the cut for reading: at each step show the change that frees the most users. Redundant routes
   mean some steps free nobody alone (`before == after`); they are still required together.

**Why not a simple greedy plan?** The first version removed, at each step, the single edge that left the
fewest exposed users. With two redundant routes through the same group, removing one frees nobody, so it
preferred evicting users one at a time and produced a 25-step plan where 5 steps were enough. A regression
test (`test_plan_finds_the_smallest_set_of_changes`) keeps that from coming back.

## Synthetic domains

`generator.py` builds a tiered company, then plants misconfigurations in a fixed order (misconfigs=N means
"the first N"). The random choices inside each misconfiguration (which server, which department, which
admin) come from `random.Random(seed)`, so the same seed always gives the same domain. The tests assert
that a clean domain has no path, that every extra misconfiguration can only add exposure and that the
computed cut always closes every path.

## Limits

- Unit costs only; no notion of noise, difficulty or required tooling.
- 13 relationship types. No Group Policy, trusts, AD CS, ACL inheritance or Kerberoasting.
- The graph shows what is *possible* in the data, not what controls such as EDR would stop.
