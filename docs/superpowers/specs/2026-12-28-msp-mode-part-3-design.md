# MSP mode, part 3: skipping DNS verification for one customer

For an MSP that sets up a customer's DNS itself and can't add the verification
records yet.

## The switch

- `organizations.verification_off_until`: a date, empty = verification is on.
  Nothing has to switch it back on; after the date it no longer counts.
- Only MSP admins, on the Customers page: 1, 7, 14 or 30 days. Choosing again
  replaces the date; they can also turn verification back on early.
- Not for a customer whose provider access is off. Turning access off ends it.
- Works only while MSP mode is on.
- Logged for both sides, with the end date. Shown as a badge on the Customers
  page and in Manage organizations, and to the customer under Provider access
  and where domains are added.

## The domains

- While it's on, domains that are added, or are waiting for verification when
  it's switched on, become `verified` with `added_without_verification` set.
- They keep working after the end date, with the badge "added without
  verification".
- The mark goes away once the DNS record is found: by "Check now", or by the
  hourly check in the first 30 days. A subdomain's goes with its root domain's.

## What such a domain can't do

It gets DNS checks, reports and a hosted report address like any other domain.
Nobody proved who controls it, so it never counts for:

- signing in: which email addresses may use an organization's provider, and
  which organization an email address belongs to;
- a Google Workspace mailbox read with the server's own service account.

Both read `verified_domain_names` or `_org_for_email_domain`, which leave these
domains out. A test covers each.
