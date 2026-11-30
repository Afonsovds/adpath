"""Synthetic Active Directory domains for practising attack-path analysis.

Nothing here is read from a real directory. The generator builds a plausible
company (CORP.LOCAL) that follows a sensible tiered design, so a domain with
zero misconfigurations has no attack path at all, and then adds well-known
misconfigurations one at a time. The random seed makes every domain reproducible.
"""

from __future__ import annotations

import random
from dataclasses import dataclass

from .models import Edge, Graph, Node

DOMAIN = "CORP.LOCAL"
SIZES = {"small": (24, 10, 3), "medium": (120, 40, 8), "large": (400, 120, 20)}  # users, workstations, servers
DEFAULT_MISCONFIGS = {"small": 3, "medium": 5, "large": 6}
DEPARTMENTS = ("HR", "SALES", "FINANCE", "ENGINEERING", "MARKETING")
FIRST_NAMES = ("Ana", "Bruno", "Carla", "Diogo", "Eva", "Filipe", "Gina", "Hugo", "Ines", "Joao",
               "Katia", "Luis", "Marta", "Nuno", "Olga", "Pedro", "Rita", "Sergio", "Teresa", "Vasco")
LAST_NAMES = ("Almeida", "Barros", "Costa", "Dias", "Esteves", "Faria", "Gomes", "Henriques", "Lopes",
              "Machado", "Neves", "Oliveira", "Pinto", "Ramos", "Silva", "Teixeira", "Vieira", "Xavier")


def _name(label: str) -> str:
    return f"{label}@{DOMAIN}"


def _host(label: str) -> str:
    return f"{label}.{DOMAIN}"


def _person(rng: random.Random, used: set[str]) -> str:
    for _ in range(30):
        name = (rng.choice(FIRST_NAMES)[0] + rng.choice(LAST_NAMES)).upper()
        if name not in used:
            break
    else:
        name = f"{name}{len(used)}"
    used.add(name)
    return name


@dataclass
class _World:
    graph: Graph
    rng: random.Random
    domain: str
    dc: str
    domain_admins: list[str]
    server_group: str
    helpdesk_group: str
    dept_groups: dict[str, str]
    dept_users: dict[str, list[str]]
    helpdesk: list[str]
    server_admins: list[str]
    service_accounts: list[str]
    workstations: list[str]
    servers: list[str]

    def edge(self, source: str, target: str, kind: str) -> None:
        self.graph.add_edge(Edge(source, target, kind))


# Each misconfiguration adds the edges of a classic mistake and returns a user an attacker could
# start from. They are applied in this order, so misconfigs=N means "the first N".

def _da_session_on_server(w: _World) -> str:
    w.edge(w.rng.choice(w.servers), w.rng.choice(w.domain_admins), "HasSession")
    return w.rng.choice(w.server_admins)


def _nested_group(w: _World) -> str:
    dept = w.rng.choice(DEPARTMENTS)
    w.edge(w.dept_groups[dept], w.server_group, "MemberOf")
    return w.rng.choice(w.dept_users[dept])


def _helpdesk_resets_admin(w: _World) -> str:
    w.edge(w.helpdesk_group, w.rng.choice(w.domain_admins), "ForceChangePassword")
    return w.rng.choice(w.helpdesk)


def _delegation_to_dc(w: _World) -> str:
    everyone = [user for dept in DEPARTMENTS for user in w.dept_users[dept]]
    user, service = w.rng.choice(everyone), w.rng.choice(w.service_accounts)
    w.edge(user, service, "GenericWrite")
    w.edge(service, w.dc, "AllowedToDelegate")
    return user


def _writedacl_on_domain(w: _World) -> str:
    dept = w.rng.choice(DEPARTMENTS)
    w.edge(w.dept_groups[dept], w.domain, "WriteDacl")
    return w.rng.choice(w.dept_users[dept])


def _da_session_on_workstation(w: _World) -> str:
    w.edge(w.rng.choice(w.workstations), w.rng.choice(w.domain_admins), "HasSession")
    return w.rng.choice(w.helpdesk)


MISCONFIGURATIONS = (
    _da_session_on_server,
    _nested_group,
    _helpdesk_resets_admin,
    _delegation_to_dc,
    _writedacl_on_domain,
    _da_session_on_workstation,
)
MAX_MISCONFIGS = len(MISCONFIGURATIONS)


def generate(size: str = "small", seed: int = 1, misconfigs: int | None = None) -> Graph:
    if size not in SIZES:
        raise ValueError(f"unknown size {size!r} (choose from: {', '.join(SIZES)})")
    count = DEFAULT_MISCONFIGS[size] if misconfigs is None else misconfigs
    if not 0 <= count <= MAX_MISCONFIGS:
        raise ValueError(f"misconfigs must be between 0 and {MAX_MISCONFIGS}")

    rng = random.Random(seed)
    users_n, workstations_n, servers_n = SIZES[size]
    graph = Graph()

    def add(node_id: str, kind: str, **flags: bool) -> str:
        graph.add_node(Node(node_id, kind, **flags))
        return node_id

    def link(source: str, target: str, kind: str) -> None:
        graph.add_edge(Edge(source, target, kind))

    # Infrastructure and privileged groups (tier 0)
    domain = add(DOMAIN, "Domain", high_value=True)
    da_group = add(_name("DOMAIN ADMINS"), "Group", high_value=True)
    ea_group = add(_name("ENTERPRISE ADMINS"), "Group", high_value=True)
    admins = add(_name("ADMINISTRATORS"), "Group", high_value=True)
    dc = add(_host("DC01"), "Computer", high_value=True)
    link(da_group, admins, "MemberOf")
    link(ea_group, admins, "MemberOf")
    link(da_group, domain, "DCSync")
    link(ea_group, domain, "DCSync")
    link(admins, dc, "AdminTo")

    # Ordinary groups and machines
    helpdesk_group = add(_name("IT HELPDESK"), "Group")
    server_group = add(_name("SERVER ADMINS"), "Group")
    dept_groups = {dept: add(_name(dept), "Group") for dept in DEPARTMENTS}
    servers = [add(_host(f"SRV{i:02d}"), "Computer") for i in range(1, servers_n + 1)]
    workstations = [add(_host(f"WS{i:03d}"), "Computer") for i in range(1, workstations_n + 1)]
    for workstation in workstations:
        link(helpdesk_group, workstation, "AdminTo")  # helpdesk administers workstations: by design
    for server in servers:
        link(server_group, server, "AdminTo")  # server admins administer servers: by design

    # People
    used: set[str] = set()
    admins_n = 3 if size == "large" else 2
    helpdesk_n = max(2, users_n // 15)
    server_admins_n = max(2, users_n // 20)
    dept_n = users_n - (admins_n + 2 + helpdesk_n + server_admins_n)

    domain_admins = []
    for _ in range(admins_n):
        user = add(_name(f"ADM-{_person(rng, used)}"), "User", high_value=True)
        link(user, da_group, "MemberOf")
        link(dc, user, "HasSession")
        domain_admins.append(user)

    helpdesk = []
    for _ in range(helpdesk_n):
        user = add(_name(_person(rng, used)), "User")
        link(user, helpdesk_group, "MemberOf")
        link(rng.choice(workstations), user, "HasSession")
        helpdesk.append(user)

    server_admins = []
    for _ in range(server_admins_n):
        user = add(_name(_person(rng, used)), "User")
        link(user, server_group, "MemberOf")
        link(rng.choice(servers), user, "HasSession")
        server_admins.append(user)

    service_accounts = []
    for label in ("SVC-SQL", "SVC-BACKUP"):
        user = add(_name(label), "User")
        link(rng.choice(servers), user, "HasSession")
        service_accounts.append(user)

    dept_users: dict[str, list[str]] = {dept: [] for dept in DEPARTMENTS}
    for index in range(dept_n):
        dept = DEPARTMENTS[index % len(DEPARTMENTS)]
        user = add(_name(_person(rng, used)), "User")
        link(user, dept_groups[dept], "MemberOf")
        link(workstations[index % len(workstations)], user, "HasSession")
        dept_users[dept].append(user)

    # A former administrator whose account is disabled but still holds a dangerous right.
    # Disabled accounts cannot be used, so this must never show up as an attack path.
    old_admin = add(_name("OLD-ADMIN"), "User", enabled=False)
    link(old_admin, da_group, "GenericAll")

    world = _World(graph, rng, domain, dc, domain_admins, server_group, helpdesk_group, dept_groups,
                   dept_users, helpdesk, server_admins, service_accounts, workstations, servers)
    footholds: list[str] = []
    for misconfiguration in MISCONFIGURATIONS[:count]:
        foothold = misconfiguration(world)
        if foothold not in footholds:
            footholds.append(foothold)
    for foothold in footholds[:2]:
        graph.mark_owned(foothold)
    return graph
