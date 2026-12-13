# Investigating a timestamp conflict across two hosts

Could activity on a Windows workstation explain a sign-in on a file server?
In this hypothetical case, an earlier file timestamp challenges the proposed
sequence. The illustrations are teaching examples. The [offline demo](./case-ip-kvm.md)
uses a separate, bundled case.

## 1. Test the first hypothesis

![Compare workstation processes with file server sign-ins](./screenshots/dfir-run-01-init.png)

Suppose a workstation starts PowerShell shortly before a network sign-in on
a file server. One explanation is that someone reused credentials from the
workstation. An administrator running a routine task could produce a similar
sequence. Look for records that distinguish the two explanations.

| Source | Tool | What to check |
|---|---|---|
| Workstation process CSV | `get_process_tree` | Parent process, command line, user and start time |
| File server security log exported as JSON | `analyze_windows_logons` | Account, source workstation, logon type and event time |

## 2. Trace the suspected sequence

![Possible links between PowerShell, credential access and remote file share activity](./screenshots/dfir-run-02-investigate.png)

A PowerShell process could explain script execution. A separate record would
need to show access to credential material. A network sign-in alone cannot
establish which share was used or how the user authenticated. Even if all
three activities occurred, the sequence leaves Pass-the-Hash unproven.

Compare the accounts and sessions on both hosts. Use `correlate_timeline`
to look for records from different sources that share an actor or target
within a time window. Check the original records before linking them.
The older `correlate_events` tool compares USB and logon events only.

## 3. Revisit the timeline

![A file timestamp precedes the sign-in. Check clock settings and task history.](./screenshots/dfir-run-03-contradiction.png)

In the example, a file timestamp on the server predates the sign-in.
Use `extract_mft_timeline` to locate the file in an exported Master File
Table. Compare the underlying timestamp fields and check time zones, clock
skew and file copy history. A timestamp discrepancy alone cannot establish
deliberate timestamp manipulation or earlier access by the same person.

Suppose an older scheduled task also appears on the server. Check the
task registration and execution records for its creator, account and action.
The task could be routine maintenance unrelated to the sign-in.

## 4. Review the evidence and audit trail

![Review the earlier task record and verify the audit chain while keeping attribution open](./screenshots/dfir-run-04-final.png)

A defensible case note might read, “The file timestamp predates the sign-in.
We still need to establish who created the scheduled task, whether it ran or
played any role in the sign-in. Credential reuse remains unconfirmed.”

In a [dual-model investigation](./investigations.md), compare each claim
in `report.json` with the records cited during analysis, challenge and review. In each
role's directory, follow the citation's `call` in `calls.jsonl` and its
`audit_id` in `audit.jsonl`. The audit chain stores tool inputs and SHA-256
digests of outputs. Keep the source exports and any full outputs needed for
review separately. A successful chain check establishes internal consistency of the log.
It cannot identify who signed in or validate an interpretation.
