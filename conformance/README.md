# The conformance checker

Fauxbus is a fake, and a fake is only as good as its last comparison
with the real thing.  This checker asks real Globus and Fauxbus the same
questions, using the same client code, and shows the answers side by side.  It runs from a clone, with your own Globus app
registration.  Nobody needs a shared Globus tenancy, and nobody's
credentials leave their machine.

It isn't part of the PyPI package.  Run it whenever you want to see
for yourself that Fauxbus answers the way Globus does — before you
trust it in your own project, or just because you're curious.  You don't
need to take our word for it, and you don't need anyone's permission.

Nothing ever *requires* a run — not a release, not a pull request.  It's
heavily recommended whenever the SDK pin moves or Fauxbus imitates
something new, because that's when a fake drifts.  If yours turns up a
difference, the report is safe to attach to an issue (see "Sharing the
report").

## What you need

- A clone of this repository, with the conformance extra installed:

      pip install -e '.[conformance]'

  That installs the exact globus-sdk version Fauxbus is held to.  The
  checker warns you if a different one is installed.

- A Globus **native app** registration.  That's the public kind, with
  no client secret.  Create one at
  <https://app.globus.org/settings/developers> and copy its client id.

- Optionally, a **second identity** of your own: another login you
  control, such as a work and a personal account, or a privileged and a
  regular one.  With it, the checker can test invitations from both
  ends.

## Running it

    python conformance/check.py --client-id <your client id>
    python conformance/check.py --client-id <your client id> --second-identity
    python conformance/check.py --client-id <your client id> --read-only

It prints a sign-in link.  Open it, sign in, and paste the code back.
With `--second-identity` it asks a second time.  Sign in as the other
identity, choosing a different account if Globus offers the first one.
`FAUXBUS_CONFORMANCE_CLIENT_ID` works in place of `--client-id`.

## What it does to your Globus account

**Reads**, never changed:

- who you are (`userinfo`) and your identity record
- your groups
- the first of your existing groups (by id), with every `include`

**Writes**, all on one scratch group named `fauxbus-conformance-<random>`:

1. Create the group.  You become its admin.
2. Try to add yourself.  This *should* be refused, and the shape of that
   refusal is the point: no SDK fixture records a failed batch entry.
3. With `--second-identity`: invite your second identity, accept as it,
   make it a manager, remove it, add it back, and have it leave.  The
   invitation email goes to your own inbox.
4. Delete the group, then read it back to record the not-found error.

Step 4 runs however the run ends.  If deletion fails, the checker says
so on stderr, prints the group's id, and exits 2.  Delete that group by
hand at app.globus.org.

**Never:**
- touches a group it didn't create
- adds anyone but you
- removes the last admin of a group.  If Globus allowed that, the
  scratch group would be left with no one able to delete it.
- writes a token to disk, or puts one in the report

## Reading the result

Output looks like this (the difference shown is an invented example):

    question                                 Globus   Fauxbus  verdict
    -------------------------------------  --------  --------  -------
    userinfo                                    200       200  match
    batch add (self, already admin)             200       200  DIFFERS
                                               ! $.errors.add[].detail: only Fauxbus sends it (str)

- **match**: same status, same shape.
- **DIFFERS**: Fauxbus disagrees with Globus.  Fauxbus has to change,
  or a guess in SPEC.md just got corrected.  The lines under it say
  where.
- **skipped**: not asked, with the reason in the report.

The read-only questions run against two different worlds: your real
account, and a seeded stand-in.  Values can't match there, so only the
shape is compared.  The scratch-group questions start from the same
place on both sides, so statuses, roles and error codes have to match
as well.  `-v` also prints notes: differences the two worlds explain on
their own, like your organization against the stand-in's.

Exit status: 0 if everything matched, 1 if anything differed, 2 if
cleanup failed.

## When your code works on Fauxbus and fails on Globus

The checker is also a quick way to split a Globus problem in half.  It
makes the same SDK calls your code probably does.  Run it (with your
own app's client id, if your app is a native one) and see which half
the problem lives in:

- **The checker can't sign you in, or its Globus column fails across
  the board** (401s, 403s, a consent error): it's your setup, not your
  code and not Fauxbus.  Check the app registration (the checker needs
  a native app) and which identity you signed in with.
- **Every question matches**: Globus and Fauxbus agree on everything
  the checker asks.  The difference is in something it doesn't ask —
  another scope, a confidential client, a call Fauxbus doesn't imitate.
  Compare that call by hand; the report's scrubbed Globus bodies show
  you what real Globus sent.
- **A question DIFFERS**: you may have found the reason, and it's a
  Fauxbus bug either way.  Attach the report to an issue.

It only asks its own seventeen questions with its own scopes, so a
clean run narrows the problem down rather than ruling Globus out.

## Sharing the report

The checker writes a JSON report to `conformance/reports/` (gitignored).
Before anything is written:
- **Removed:** names, usernames, emails, organizations, your identity
  provider's display name, and group names and descriptions.  Each
  becomes a placeholder that keeps only its length.
- **Replaced:** every UUID becomes a stable `uuid-N`, and every email
  becomes a stable `person-N@example.org`.  "Stable" means the same id
  maps to the same placeholder everywhere, so the relationships survive.
- **Kept:** what Globus said — statuses, roles, error codes, timestamp
  formats, and which fields exist.

Read it before you share it, then attach it to an issue at
<https://github.com/atmarx/fauxbus/issues>.  Each report is a recording
session, and each one moves guesses in SPEC.md's recording list from
PROVISIONAL to RECORDED, or corrects them.

## How it stays honest

`tests/test_conformance_checker.py` runs the Fauxbus side against
itself in CI.  It checks that every question agrees with itself, the
scratch group is really deleted, the comparison catches a missing field,
a wrong status and a timestamp-format difference, and the report keeps
no name, email or id.  CI can't run the real side.  That part is yours.
