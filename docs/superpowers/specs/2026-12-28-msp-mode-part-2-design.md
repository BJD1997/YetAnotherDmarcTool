# MSP mode, part 2: approving visits, and the log

## Approving visits

- `organizations.msp_access` becomes `always`, `ask` or `off`. The customer's
  org admins choose under Settings → Provider access.
- With `ask`, MSP staff send a request with a reason (`msp_requests`). The
  customer's org admins see it behind the bell and on that page. An unanswered
  request lapses after seven days.
- An approval is for one person and one visit, started within 24 hours.
- Switching to `ask` doesn't end a running visit; `off` does.

## The log

- `msp_events`, one line per action: access (asked, approved, opened, left),
  view, change. Belongs to the customer; the MSP can read its own staff's lines
  but not write them (row-level security).
- A change is written as "started" and committed before the route runs, then
  completed with the result. Without a line there is no change.
- Names of changed fields are logged, never values.
- A view counts once per visit and page. Data every page loads isn't logged.
- `services/msp_actions.py` lists every route a visitor may use with its name
  in the log. A change that isn't listed is refused. A test compares the list
  with the real routes.
- MSP admins see all customers, a customer's org admins their own
  organization. Both filter and download CSV (50,000 lines at most). Lines,
  requests and visits are kept for 365 days, like the sign-in log.
