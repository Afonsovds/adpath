# Active Directory for beginners

This is a simplified primer for reading `adpath` output. It is not a substitute for a course or the
official documentation, so check anything important against those.

## 1. What Active Directory is

Companies with many Windows computers need one place to say *who* people are and *what they may do*.
Active Directory (AD) is that place: a directory of objects stored on special servers called
**domain controllers (DCs)**. The group of objects they manage is a **domain** (here `CORP.LOCAL`).
Whoever controls the DC controls the whole domain, which is why attackers aim at it.

## 2. The objects `adpath` uses

| Object | What it is | Example |
|---|---|---|
| **User** | A person or a service account | `ANA.SILVA@CORP.LOCAL` |
| **Group** | A collection of users (and other groups) that rights are given to | `IT HELPDESK@CORP.LOCAL` |
| **Computer** | A workstation or server joined to the domain | `SRV02.CORP.LOCAL` |
| **Domain** | The domain itself | `CORP.LOCAL` |

Some objects are **high value** (tier 0): Domain Admins, Enterprise Admins, the DC and the domain.
An attack path is a way to reach one of them.

## 3. Groups and nesting: `MemberOf`

Rights are usually given to groups, not people. If a user is in a group, they get everything the group
has. Groups can also contain other groups ("nesting"), so a right can travel through several levels.
This is convenient and very easy to get wrong: one mistaken nesting can silently give a whole
department admin rights. In the graph this is the free edge, because the attacker does nothing.

## 4. Local administrators: `AdminTo`

Every computer has its own **local Administrators group**. A local administrator can run code on that
machine and inspect it. Helpdesk teams are often local admins on every workstation so they can fix
problems. That is normal, until something valuable is also on those machines (see the next section).

## 5. Sessions and credentials: `HasSession`

When someone logs on to a computer, Windows keeps proof of their identity in memory so they do not have
to retype the password for every resource. Anyone with admin rights on that computer can try to steal
it. So **a powerful account that logs on to a weaker machine hands its power to whoever controls that
machine.** In the graph, `COMPUTER -[HasSession]-> USER` means "this user is logged on here".

The defence is the **tiered model**: domain admins only ever log on to tier 0 machines, never to
ordinary servers or workstations.

## 6. Permissions on AD objects (ACLs)

Every AD object has an **access control list (ACL)** saying who may do what to it. These edges are rights
one object holds over another:

| Edge | Plain meaning |
|---|---|
| `GenericAll` | Full control of the object |
| `GenericWrite` | May change most of its attributes |
| `WriteDacl` | May edit the ACL, so can grant themselves anything |
| `WriteOwner` / `Owns` | Owners can always rewrite the ACL |
| `ForceChangePassword` | May reset a user's password without knowing the old one |
| `AddMember` | May add anyone to a group |
| `AllExtendedRights` | Holds every special right, including password reset |

Over a user, these mean taking the account over. Over a group, they mean adding yourself to it.

## 7. Delegation: `AllowedToDelegate`

Some services need to act *on behalf of* a user (a web server fetching data from a database as the
visitor). Kerberos delegation allows that. If an account that can delegate is compromised, the attacker
can impersonate other users towards the services it is trusted for. Delegating to a domain controller
is especially dangerous.

## 8. `DCSync`

Domain controllers copy data between themselves through *replication*. An account holding the
replication rights can ask a DC for the password data of any user, pretending to be another DC. Only
DCs and a handful of tier-0 accounts should ever have these rights.

## 9. Thinking in graphs

- **Attack path:** a chain of edges from an account an attacker controls to a high-value target.
- **Cost:** group membership is free; every other edge is one action.
- **Choke point:** an edge that many different paths pass through.
- **Minimum cut:** the fewest edges you must remove so that no path remains. It is the most efficient
  fix, and `adpath analyze` computes it exactly.

Defenders find these paths too, because an attacker needs only one while a defender must close them all.

## 10. The defender's toolbox

| Problem | Fix |
|---|---|
| Local admin sprawl | Windows LAPS (unique local admin passwords), fewer local admins |
| Credentials left in memory | Credential Guard, the Protected Users group, tiered logon rules |
| Over-powerful ACLs | Regular ACL audits, least privilege, protect privileged objects |
| Nested group surprises | Keep privileged groups small and shallow, review membership |
| Delegation risks | "Account is sensitive and cannot be delegated", avoid delegating to DCs |
| Replication abuse | Only DCs hold replication rights, alert on any other |

Useful Windows events: 4624/4672 (logons and special privileges), 4724 (password reset), 4728/4732/4756
(group membership), 5136 (directory object changed), 4662 (object access, used for DCSync), 4769
(Kerberos service tickets). `adpath edges NAME` lists the ones relevant to each relationship.

## 11. Where to go next

- Work through the Active Directory modules of your course (for example the CPTS path) and keep this
  page next to you: every edge here shows up in real engagements.
- Browse [MITRE ATT&CK](https://attack.mitre.org/) for the techniques named in the output.
- Generate a domain, read `adpath paths -v`, and ask "what would I change to break this?" before looking
  at the fix plan.
