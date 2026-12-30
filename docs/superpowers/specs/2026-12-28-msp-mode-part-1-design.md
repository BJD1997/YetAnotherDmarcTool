# MSP mode, part 1: working in customer organizations

Part 2 adds approval per visit and the audit log (what was viewed and
changed), part 3 skipping DNS verification. Roadmap: "MSP mode".

## Who

- `MSP_MODE` (environment or Server settings, off by default) turns
  everything below on. Off again: visits end at once.
- MSP staff are users of an operator organization. Its org admins are **MSP
  admins**. An MSP admin gives other members a role on the Team page:
  **engineer** or **viewer** (`users.msp_role`). No role: no access.
- The platform's own admin accounts can't visit: they aren't a person in the
  MSP's organization.

## Customer's choice

`organizations.msp_access`. Off for existing organizations, on for ones
created while MSP mode is on. Only the customer's own org admins change it
(Settings → General). Off ends running visits at once. Operator and public
demo organizations can't be visited.

## A visit

- `msp_visits`: customer, who, role, IP address, start, end. Row-level
  security puts it with the customer. `user_sessions.visit_id` points at the
  running one. Eight hours at most.
- `get_current_user` is the only way into an organization's data. During a
  visit it returns a `Visitor` in the customer's organization, never a `User`
  row, and checks everything again on each request: mode, role, the
  customer's choice, the visit itself.
- Writes are refused unless listed (`services/msp.py`). Engineers can't
  change people, sign-in, passkey rules or MSP access: that would let them
  stay after the customer closes the door. Viewers can't write at all. A test
  compares every route with a fixed list, so a new one can't open unnoticed.
- Their own account pages are closed during a visit.
- The browser sends the organization it shows (`X-Organization`). When
  another tab opened or left a customer, the server refuses and the page
  reloads, so a change never lands in the wrong organization.

## Screens

- **Customers** in the dashboard menu for MSP staff: every organization, with
  Open, or that the customer has access turned off.
- A banner on every page during a visit, with Leave.
- Customer: Settings → General → Access for your provider, with the last visits.
