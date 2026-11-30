"""Catalogue of edge types: what each one means, how it is abused, detected and fixed.

An edge ``A -[Type]-> B`` reads: "if an attacker controls A, this relationship
lets them gain control of (or privileges over) B". The explanations stay at the
concept level on purpose: they are there to teach, not to give an attack recipe.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class EdgeInfo:
    type: str
    cost: int  # 0 = automatic (nothing to do), 1 = the attacker has to act
    summary: str
    abuse: str
    technique: str  # MITRE ATT&CK technique, empty when there is none
    detection: str
    mitigation: str
    remediation: str  # template with {source} and {target}


def _info(*args: object) -> tuple[str, EdgeInfo]:
    info = EdgeInfo(*args)  # type: ignore[arg-type]
    return info.type, info


EDGES: dict[str, EdgeInfo] = dict(
    (
        _info(
            "MemberOf", 0,
            "The source is a member of the target group, so it inherits every right the group has.",
            "Nothing to exploit: membership is automatic. Nested groups are how long, hidden chains appear.",
            "",
            "Group membership changes: events 4728, 4732 and 4756 (member added to a security group).",
            "Keep privileged groups small, avoid deep nesting and review membership regularly.",
            "Remove {source} from the group {target}.",
        ),
        _info(
            "AdminTo", 1,
            "The source is a local administrator on the target computer.",
            "An administrator can run code on the machine and read its memory, including the "
            "credentials of anyone who is logged on.",
            "T1021.002 Remote Services: SMB/Windows Admin Shares",
            "Event 4624 (logon type 3 or 10) from unusual sources, 4672 (special privileges) and "
            "7045 (new service installed) on the target.",
            "Use Windows LAPS so local admin passwords are unique, apply a tiered administration "
            "model and remove unnecessary local admin rights.",
            "Remove {source} from the local Administrators group of {target}.",
        ),
        _info(
            "HasSession", 1,
            "The target user has a logon session on the source computer.",
            "Whoever controls that computer can steal the logged-on user's credentials or tokens "
            "from memory.",
            "T1003.001 OS Credential Dumping: LSASS Memory",
            "Sysmon event 10 (process access to lsass.exe) and EDR alerts for credential access.",
            "Enable Credential Guard, put privileged accounts in Protected Users and never log in "
            "with privileged accounts on lower-tier machines.",
            "Stop {target} from logging on to {source} (use a dedicated admin workstation) and "
            "log the session off.",
        ),
        _info(
            "ForceChangePassword", 1,
            "The source can reset the target user's password without knowing the current one.",
            "Resetting the password lets the attacker sign in as that user.",
            "T1098 Account Manipulation",
            "Event 4724 (password reset attempt), especially from a non-admin or at odd hours.",
            "Restrict the 'Reset password' right to a very small admin group and never grant it "
            "over privileged accounts.",
            "Remove the Reset Password right that {source} holds over {target}.",
        ),
        _info(
            "GenericAll", 1,
            "The source has full control over the target object.",
            "Full control allows changing group membership, resetting passwords or editing "
            "attributes, depending on the type of the target.",
            "T1098 Account Manipulation",
            "Events 5136 (directory object modified), 4738 (user changed) and 4728/4756 "
            "(group membership changed).",
            "Audit ACLs regularly, remove rights nobody needs and watch objects protected by AdminSDHolder.",
            "Remove the GenericAll right that {source} holds over {target}.",
        ),
        _info(
            "GenericWrite", 1,
            "The source can write most attributes of the target object.",
            "Writable attributes can be abused to take the object over, for example by changing a "
            "user's logon script or service principal name.",
            "T1098 Account Manipulation",
            "Event 5136 for the attribute that was changed.",
            "Audit ACLs and give write access only to the attributes a role really needs.",
            "Remove the GenericWrite right that {source} holds over {target}.",
        ),
        _info(
            "WriteDacl", 1,
            "The source can edit the access control list (DACL) of the target.",
            "Editing the ACL lets the attacker grant themselves any right over the target, so "
            "WriteDacl is effectively full control.",
            "T1098 Account Manipulation",
            "Event 5136 for changes to nTSecurityDescriptor, and 4662.",
            "Audit who can modify ACLs, especially on the domain object and privileged groups.",
            "Remove the WriteDacl right that {source} holds over {target}.",
        ),
        _info(
            "WriteOwner", 1,
            "The source can change the owner of the target object.",
            "The owner can always rewrite the ACL, so taking ownership leads to full control.",
            "T1098 Account Manipulation",
            "Event 5136 for owner changes.",
            "Audit object owners and remove WriteOwner from non-admin principals.",
            "Remove the WriteOwner right that {source} holds over {target}.",
        ),
        _info(
            "Owns", 1,
            "The source owns the target object.",
            "Owners can always rewrite the object's ACL and therefore grant themselves full control.",
            "T1098 Account Manipulation",
            "Event 5136 for owner or ACL changes.",
            "Make privileged admin groups, not ordinary users, the owners of sensitive objects.",
            "Change the owner of {target} to a privileged admin group instead of {source}.",
        ),
        _info(
            "AddMember", 1,
            "The source can add members to the target group.",
            "Adding any account, including one the attacker controls, grants the group's rights.",
            "T1098 Account Manipulation",
            "Events 4728, 4732 and 4756 (member added to a security group).",
            "Restrict who can modify privileged groups and alert on every change to them.",
            "Remove the right of {source} to add members to {target}.",
        ),
        _info(
            "AllExtendedRights", 1,
            "The source holds every extended right on the target, such as resetting passwords.",
            "Extended rights include resetting a user's password, so this usually amounts to "
            "taking over the account.",
            "T1098 Account Manipulation",
            "Events 4724 (password reset) and 5136.",
            "Grant specific extended rights only to the roles that need them.",
            "Remove the AllExtendedRights right that {source} holds over {target}.",
        ),
        _info(
            "AllowedToDelegate", 1,
            "The source is trusted to delegate to the target computer's services "
            "(Kerberos constrained delegation).",
            "A compromised delegating account can request Kerberos tickets that impersonate other "
            "users to the target service.",
            "T1558 Steal or Forge Kerberos Tickets",
            "Event 4769 with S4U ticket requests coming from the delegating account.",
            "Mark sensitive accounts 'cannot be delegated' (or add them to Protected Users) and "
            "avoid delegation to domain controllers.",
            "Remove the delegation of {source} to {target}.",
        ),
        _info(
            "DCSync", 1,
            "The source holds the directory replication rights on the domain.",
            "Those rights let it ask a domain controller for the password data of any account, "
            "including krbtgt, as if it were another domain controller.",
            "T1003.006 OS Credential Dumping: DCSync",
            "Event 4662 using the DS-Replication-Get-Changes(-All) rights from a source that is "
            "not a domain controller.",
            "Only domain controllers and a tiny number of tier-0 accounts should hold replication "
            "rights; alert on any other.",
            "Remove the replication rights that {source} holds on {target}.",
        ),
    )
)


def remediation(edge_type: str, source: str, target: str) -> str:
    """The concrete change that removes one edge, in plain English."""
    return EDGES[edge_type].remediation.format(source=source, target=target)
