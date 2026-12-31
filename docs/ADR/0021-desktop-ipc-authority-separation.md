# ADR-0021: Separate agent requests from owner control in Desktop IPC

Date: 2026-09-10. Status: accepted for the bounded desktop adapter.

## Problem

The Desktop IPC and stdio MCP surfaces authenticated transport possession, but not authority role.
Any authenticated caller could declare `AllowedUnderPolicy`, approve its own pending request,
present another caller's predictable numeric lease id, spawn a process, revoke leases, or invoke
the global kill switch. Each downstream lease check could succeed while the untrusted agent had
supplied the fact that purported to authorize it. This violates I-2 and I-5.

## Decision

Desktop IPC requires two non-empty, distinct credentials. The agent credential reaches a
request-only surface: it may submit `GRANT <agent_id> <ttl_secs>`, which always creates a pending
owner-review request. Agent input cannot select an approval mode and cannot list, approve, deny,
consume, revoke, or kill capabilities.

The owner credential reaches the control surface. It may inspect and decide pending requests,
issue a preapproved lease, spawn through a valid lease, revoke it, or use the emergency stop. The
trust class comes only from the authenticated credential, never from a command field.

The stdio MCP process is an agent integration and therefore exposes only
`request_capability`. It provides no owner or execution tools.

## Limits

This is authority separation, not per-agent identity. `agent_id` remains untrusted review metadata.
Numeric lease ids are predictable references and are not unforgeable, subject-bound capabilities;
therefore the agent surface cannot consume them. Autonomous agent execution requires a later ADR
for per-agent credentials and non-transferable operation-scoped capabilities. The change does not
integrate market-safety review, jurisdiction policy, payment settlement, or durable anti-rollback
state, and must not be presented as closing the cross-plane ActionPermit gap.

