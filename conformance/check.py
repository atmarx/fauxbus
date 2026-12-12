"""Ask real Globus and Fauxbus the same questions, and show the answers side by side.

    python conformance/check.py --client-id <your native app's client id>
    python conformance/check.py --client-id <id> --second-identity

**Why this exists.**  Fauxbus grades everything it imitates: RECORDED
when a response fixture backs it, DOCUMENTED when the published docs
say so, PROVISIONAL when it's Fauxbus's best guess (SPEC.md, "Grades of
truth").  A guess only gets promoted or corrected by asking the real
service.  SPEC calls that the real-Globus leg of the conformance tether,
and until now it needed a Globus tenancy the project doesn't have.  This
script turns the tenancy into something anyone with a clone and their
own app registration can bring.  You run it, it signs you in, it asks
real Globus a fixed list of questions, it asks an in-process Fauxbus the
same questions, and it prints where the two disagree.  The report it
writes is scrubbed of your names, emails and ids, so you can attach it
to an issue.

**What it does to your Globus account.**  Reads first: who you are, your
identities, your groups, and one of your existing groups, never
changed.  Then one scratch group, created, used and deleted.  The only
member it ever adds is you.  With ``--second-identity`` it signs in a
second time as another identity of yours, invites that identity,
accepts the invitation as it, and removes it again.  The invitation
email goes to your own inbox.  The scratch group is deleted however the
run ends, and if deletion fails the script says so loudly and prints the
group's id so you can delete it by hand.

**What it never does.**  It never changes a group it didn't create.  It
never adds anyone but you.  It never removes the last admin of anything.
That's the one Groups guess left untested on purpose: if real Globus
allowed it, the scratch group would be stranded with no one able to
delete it.  It never writes a token to disk (token storage is in
memory), and it never records a token in the report.

**One script, two worlds, identical client code.**  The questions live
in ``run_questions`` and take globus-sdk clients as arguments.  For the
real side those clients come from a ``UserApp`` that sends you to a
browser.  For the Fauxbus side they come from the same ``UserApp``,
pointed at Fauxbus by environment variables, with ``fauxbus.testing``'s
login flow manager sitting at the keyboard.  Nothing in
``run_questions`` knows which world it's talking to.  That's the
README's "unmodified app" promise, used the other way round: to check
the fake.

Lives in the repo, not the package.  It needs globus-sdk (the
``conformance`` extra), and nobody who installs Fauxbus from PyPI to
test their own code needs it.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import secrets
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import globus_sdk
from globus_sdk import (
    AuthClient,
    GlobusAPIError,
    GlobusAppConfig,
    GroupsClient,
    GroupsManager,
    UserApp,
)
from globus_sdk.gare import GlobusAuthorizationParameters
from globus_sdk.scopes import AuthScopes, GroupsScopes

import fauxbus
from fauxbus.testing import running_fauxbus

APP_NAME = "fauxbus-conformance"

# Every group's full set of includes.  Asking for all of them at once is
# deliberate: an include the real service doesn't honour shows up as a
# key Fauxbus has and Globus lacks, which is a finding in itself.
ALL_INCLUDES = ["memberships", "my_memberships", "policies", "allowed_actions", "child_ids"]


# ----------------------------------------------------------------- one answer


@dataclass
class Answer:
    """What one side said to one question: a body, or an error, or nothing.

    ``skipped`` carries the reason a question wasn't asked at all (no
    second identity, no existing group), so the report can tell "didn't
    ask" apart from "asked and got an empty answer".
    """

    status: int | None = None
    body: Any = None
    error_code: str | None = None
    skipped: str | None = None

    @property
    def outcome(self) -> str:
        if self.skipped:
            return "skipped"
        return str(self.status)


def ask(call: Callable[[], Any]) -> Answer:
    """Run one SDK call and keep whatever came back, success or failure.

    A Globus API error is an answer too, and often the most interesting
    one: the shape of a refusal is exactly what Fauxbus has to guess most
    often.  So ``GlobusAPIError`` is caught and kept, with its status,
    its code, and the raw JSON body the SDK parsed it from.  Anything
    else (a network failure, a bug in this script) is not an answer, and
    is allowed to stop the run.
    """
    try:
        response = call()
    except GlobusAPIError as err:
        return Answer(status=err.http_status, body=err.raw_json, error_code=err.code)
    # Most SDK responses wrap a dict (``.data``).  get_my_groups is an
    # ArrayResponse, whose ``.data`` is the list.  Either way ``.data``
    # is the JSON the service sent.
    return Answer(status=response.http_status, body=response.data)


# ------------------------------------------------------------- the questions


@dataclass
class Session:
    """The clients for one signed-in identity, on one side."""

    auth: AuthClient
    groups: GroupsClient

    @property
    def manager(self) -> GroupsManager:
        return GroupsManager(self.groups)


@dataclass
class Question:
    """One step of the run.  ``same_world`` says whether both sides start equal.

    The read-only questions run against two different worlds: your real
    account on one side, a seeded fake person on the other.  Their
    *values* can't match (your name isn't the fake's name, your groups
    aren't its groups), so for those only the shape is compared, and a
    field that's null on one side and filled on the other is a note,
    not a disagreement.  The scratch-group questions start from the same
    place on both sides (one new group, one admin), so for those the
    enumerated values have to match too: an ``active`` on one side and
    an ``invited`` on the other is a real disagreement.
    """

    name: str
    same_world: bool


@dataclass
class Run:
    """Everything one side answered, in order, plus what it needs to clean up."""

    side: str
    answers: dict[str, Answer] = field(default_factory=dict)
    questions: list[Question] = field(default_factory=list)
    scratch_group: str | None = None
    cleanup_failed: str | None = None

    def record(self, question: Question, answer: Answer) -> Answer:
        self.questions.append(question)
        self.answers[question.name] = answer
        return answer


def run_questions(
    run: Run, first: Session, second: Session | None, scratch_name: str, *, writes: bool
) -> None:
    """The fixed list of questions, asked through whichever clients we were handed.

    The order matters and is the same on both sides, because the report
    lines answers up by name.  Reads come first, so a run that's going
    to fail on sign-in or scopes fails before anything is created.
    """

    def read(name: str, call: Callable[[], Any]) -> Answer:
        return run.record(Question(name, same_world=False), ask(call))

    def scratch(name: str, call: Callable[[], Any]) -> Answer:
        return run.record(Question(name, same_world=True), ask(call))

    def skip(name: str, why: str, *, same_world: bool = True) -> None:
        run.record(Question(name, same_world=same_world), Answer(skipped=why))

    # -- reads: who am I, and what do I already have.  Nothing here writes.
    me = read("userinfo", first.auth.userinfo)
    my_id = me.body.get("sub") if isinstance(me.body, dict) else None
    read("get_identities (self)", lambda: first.auth.get_identities(ids=[my_id]))
    mine = read("get_my_groups", first.groups.get_my_groups)

    # One existing group, read with every include.  This is the
    # question the scratch group can't answer on its own: what the
    # service shows a member who isn't the group's only admin.  The
    # first group by id, so a rerun asks about the same one.
    existing = sorted(g["id"] for g in (mine.body or []) if isinstance(g, dict))
    if existing:
        read(
            "get_group (existing, all includes)",
            lambda: first.groups.get_group(existing[0], include=ALL_INCLUDES),
        )
    else:
        skip("get_group (existing, all includes)", "you are in no groups", same_world=False)

    them_id = None
    if second is not None:
        them = read("userinfo (second identity)", second.auth.userinfo)
        them_id = them.body.get("sub") if isinstance(them.body, dict) else None

    if not writes:
        return

    # -- writes: one scratch group, made and unmade.  The try/finally is
    # the safety rail.  Whatever happens between creation and the end,
    # deletion is attempted, and a failed deletion is reported rather
    # than swallowed.
    created = scratch(
        "create_group",
        lambda: first.groups.create_group(
            {
                "name": scratch_name,
                "description": "Made by fauxbus's conformance checker; "
                "deleted when the run ends.",
            }
        ),
    )
    gid = created.body.get("id") if isinstance(created.body, dict) else None
    if gid is None:
        return
    run.scratch_group = gid
    try:
        scratch(
            "get_group (scratch, all includes)",
            lambda: first.groups.get_group(gid, include=ALL_INCLUDES),
        )
        # The creator is already an active admin, so adding yourself
        # should be refused.  That refusal is the point: it's the shape
        # of a *failed* batch entry, which no SDK fixture records
        # (SPEC recording list, item 34).
        scratch("batch add (self, already admin)", lambda: first.manager.add_member(gid, my_id))

        if second is None or them_id is None:
            for name in (
                "batch invite (second identity)",
                "batch accept (as second identity)",
                "batch change_role (second -> manager)",
                "get_group (scratch, two members)",
                "batch remove (second identity)",
                "batch add (second identity)",
                "batch leave (as second identity)",
            ):
                skip(name, "no second identity (run with --second-identity)")
        else:
            # The path globus-sdk 4.11.0 recorded (invite, then accept),
            # then the verbs it didn't record, each on an identity that
            # is yours.
            scratch(
                "batch invite (second identity)",
                lambda: first.manager.invite_member(gid, them_id),
            )
            scratch(
                "batch accept (as second identity)",
                lambda: second.manager.accept_invite(gid, them_id),
            )
            scratch(
                "batch change_role (second -> manager)",
                lambda: first.manager.change_role(gid, them_id, "manager"),
            )
            scratch(
                "get_group (scratch, two members)",
                lambda: first.groups.get_group(gid, include=ALL_INCLUDES),
            )
            scratch(
                "batch remove (second identity)",
                lambda: first.manager.remove_member(gid, them_id),
            )
            scratch("batch add (second identity)", lambda: first.manager.add_member(gid, them_id))
            scratch(
                "batch leave (as second identity)",
                lambda: second.manager.leave(gid, them_id),
            )
    finally:
        deleted = scratch("delete_group (scratch)", lambda: first.groups.delete_group(gid))
        if deleted.status is None or deleted.status >= 300:
            run.cleanup_failed = (
                f"the scratch group {gid} ({scratch_name!r}) was NOT deleted "
                f"(HTTP {deleted.status}, {deleted.error_code}).  Delete it by hand."
            )
        else:
            # Reading it back after deletion records the not-found
            # refusal, one more error shape for free.
            scratch("get_group (after delete)", lambda: first.groups.get_group(gid))


# ---------------------------------------------------------------- the two sides


def session_for(app: UserApp) -> Session:
    """Clients on one app, registering every scope before the single login.

    A ``UserApp`` collects scope requirements from each client built on
    it, then logs in once for all of them.  ``groups...:all`` because the
    scratch group needs create and delete.  The SDK's Groups default is
    view-only.  ``view_identities`` for the identities lookup.  The Auth
    client's defaults already bring openid, profile and email.
    """
    auth = AuthClient(app=app, app_scopes=[AuthScopes.view_identities])
    groups = GroupsClient(app=app, app_scopes=[GroupsScopes.all])
    return Session(auth=auth, groups=groups)


def fresh_login(app: UserApp) -> None:
    # prompt=login makes Globus show the sign-in page even when your
    # browser already has a session.  Without it, the second login would
    # quietly come back as the first identity.
    app.login(auth_params=GlobusAuthorizationParameters(prompt="login"))


def run_globus(client_id: str, second: bool, scratch_name: str, writes: bool) -> Run:
    """The real side.  You at a browser, pasting codes back."""
    pointed = sorted(k for k in os.environ if k.startswith("GLOBUS_SDK_SERVICE_URL_"))
    if pointed or os.environ.get("GLOBUS_SDK_ENVIRONMENT"):
        # A real side that isn't real would make the whole report a lie.
        sys.exit(
            "refusing to run: the SDK is pointed away from production Globus by "
            f"{pointed or ['GLOBUS_SDK_ENVIRONMENT']}.  Unset them and try again."
        )

    def app(label: str) -> UserApp:
        return UserApp(
            f"{APP_NAME} ({label})",
            client_id=client_id,
            config=GlobusAppConfig(token_storage="memory", login_flow_manager="command-line"),
        )

    first_app = app("first identity")
    first = session_for(first_app)
    print("\n== Sign in as your FIRST identity (the privileged one, if you have two).")
    fresh_login(first_app)
    other = None
    if second:
        second_app = app("second identity")
        other = session_for(second_app)
        print(
            "\n== Now sign in as your SECOND identity.  If the page offers your first one, "
            "choose a different account."
        )
        fresh_login(second_app)
    run = Run(side="globus")
    run_questions(run, first, other, scratch_name, writes=writes)
    return run


# The fake side's people.  Globus ID's provider UUID is RECORDED
# (globus_sdk/testing/data/auth/get_identity_providers.py).  The people
# are invented, under RFC 2606 names.
GLOBUSID_IDP = "41143743-f3c8-4d60-bbdb-eeecaba85bd9"
FIRST = "00000000-0000-4000-8000-00000000f125"
SECOND = "00000000-0000-4000-8000-00000000f2d0"
NEIGHBOUR = "00000000-0000-4000-8000-00000000f3b0"
EXISTING_GROUP = "00000000-0000-4000-8000-0000000e1157"


def fauxbus_seed(client_id: str) -> dict[str, Any]:
    """A small world shaped like yours: two identities, one group you're already in.

    Your client id is registered here as a public (native) client, so the
    fake side's configuration matches the real side's exactly.  The
    existing group has a neighbour as its admin and the first identity
    as a plain member, the common case for someone reading a group they
    belong to.
    """

    def person(identity_id: str, handle: str, name: str) -> dict[str, Any]:
        return {
            "identities": {
                identity_id: {
                    "username": f"{handle}@globusid.org",
                    "identity_provider": GLOBUSID_IDP,
                    "name": name,
                    "email": f"{handle}@example.org",
                    "organization": "Example University",
                }
            }
        }

    return {
        "identity_providers": {GLOBUSID_IDP: {"name": "Globus ID"}},
        "accounts": {
            FIRST: person(FIRST, "first", "First Identity"),
            SECOND: person(SECOND, "second", "Second Identity"),
            NEIGHBOUR: person(NEIGHBOUR, "neighbour", "A Neighbour"),
        },
        "clients": {client_id: {"public_client": True, "name": APP_NAME}},
        "groups": {
            EXISTING_GROUP: {
                "name": "An Existing Group",
                "description": "Seeded for the read-only questions.",
                "memberships": {
                    NEIGHBOUR: {
                        "username": "neighbour@globusid.org",
                        "role": "admin",
                        "status": "active",
                    },
                    FIRST: {"username": "first@globusid.org", "role": "member", "status": "active"},
                },
            }
        },
    }


def run_fauxbus(client_id: str, second: bool, scratch_name: str, writes: bool) -> Run:
    """The fake side.  Same UserApp, with fauxbus.testing at the keyboard."""
    with running_fauxbus(seed=fauxbus_seed(client_id)) as fb:

        def app(label: str, account: str) -> UserApp:
            return UserApp(
                f"{APP_NAME} ({label})",
                client_id=client_id,
                config=GlobusAppConfig(
                    token_storage="memory", login_flow_manager=fb.login_flow_manager(account)
                ),
            )

        first_app = app("first identity", FIRST)
        first = session_for(first_app)
        fresh_login(first_app)
        other = None
        if second:
            second_app = app("second identity", SECOND)
            other = session_for(second_app)
            fresh_login(second_app)
        run = Run(side="fauxbus")
        run_questions(run, first, other, scratch_name, writes=writes)
        return run


# --------------------------------------------------------- comparing shapes

UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")

# Keys whose *values* are part of the contract, not the data: a status
# of "active" versus "invited" is the service's answer, where a name is
# just whoever you are.  Compared exactly when both worlds start equal.
ENUM_KEYS = frozenset(
    {
        "status",
        "role",
        "code",
        "group_type",
        "group_visibility",
        "group_members_visibility",
        "identity_type",
        "status_reason",
    }
)


def describe(key: str, value: Any) -> str:
    """One leaf value, as a type the report can compare without seeing the value.

    Timestamps keep their *format* (digits become 9s) because the format
    is the contract.  Groups and Transfer spell time differently, and a
    consumer comparing strings would notice.  UUIDs are just "uuid".
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "bool"
    if isinstance(value, int):
        return "int"
    if isinstance(value, float):
        return "float"
    if isinstance(value, str):
        if key in ENUM_KEYS:
            return f"str={value}"
        if UUID.match(value):
            return "uuid"
        if TIMESTAMP.match(value):
            return "time " + re.sub(r"\d", "9", value)
        return "str"
    return type(value).__name__


def shape(body: Any) -> dict[str, set[str]]:
    """Flatten a JSON body into {path: {descriptions}}.

    ``$.accept[].status`` is the ``status`` of every entry in the
    ``accept`` list.  The elements of a list share one path, so the
    descriptions are a set: an identity list where some entries have an
    organization and some have null shows ``{"str", "null"}``.  An empty
    list is recorded as such, because a path missing *under* an empty
    list on one side isn't a disagreement.  That side just had nothing
    to show.  Dict keys that are UUIDs collapse to ``<uuid>`` so your ids
    never become paths.
    """
    out: dict[str, set[str]] = {}

    def walk(node: Any, path: str, key: str) -> None:
        if isinstance(node, dict):
            out.setdefault(path, set()).add("object")
            for k, v in node.items():
                name = "<uuid>" if UUID.match(str(k)) else str(k)
                walk(v, f"{path}.{name}", str(k))
        elif isinstance(node, list):
            out.setdefault(path, set()).add("list" if node else "empty list")
            for item in node:
                walk(item, f"{path}[]", key)
        else:
            out.setdefault(path, set()).add(describe(key, node))

    walk(body, "$", "")
    return out


def _drop_values(descriptions: set[str]) -> set[str]:
    return {d.split("=", 1)[0] for d in descriptions}


def compare(question: Question, ours: Answer, theirs: Answer) -> tuple[list[str], list[str]]:
    """Where Fauxbus (``ours``) and Globus (``theirs``) disagree, and what's merely noted.

    Returns (differences, notes).  A difference is something Fauxbus
    should change, or a guess the report has just corrected.  A note
    is something the two worlds couldn't have agreed on anyway.
    """
    diffs: list[str] = []
    notes: list[str] = []
    if ours.skipped or theirs.skipped:
        if bool(ours.skipped) != bool(theirs.skipped):
            diffs.append("asked on one side only")
        return diffs, notes
    if ours.status != theirs.status:
        diffs.append(f"HTTP status: Globus {theirs.status}, Fauxbus {ours.status}")
    if ours.error_code != theirs.error_code and (ours.error_code or theirs.error_code):
        diffs.append(f"error code: Globus {theirs.error_code}, Fauxbus {ours.error_code}")

    a, b = shape(theirs.body), shape(ours.body)

    def under_empty_list(path: str, other: dict[str, set[str]]) -> bool:
        # Is some list above this path empty (or absent) on the other side?
        parts = path.split("[]")[:-1]
        prefix = ""
        for part in parts:
            prefix += part
            if other.get(prefix) == {"empty list"}:
                return True
            prefix += "[]"
        return False

    for path in sorted(set(a) | set(b)):
        g, f = a.get(path), b.get(path)
        if g is None or f is None:
            side, other = ("Globus", b) if f is None else ("Fauxbus", a)
            if under_empty_list(path, other):
                notes.append(f"{path}: only {side} had entries here")
            else:
                diffs.append(f"{path}: only {side} sends it ({', '.join(sorted(g or f))})")
            continue
        if not question.same_world:
            g, f = _drop_values(g), _drop_values(f)
        if g == f:
            continue
        # null on one side and a value on the other.  In two different
        # worlds that's who you are (you have an organization, the fake
        # person doesn't).  In the same world it's a real disagreement.
        if not question.same_world and ("null" in g) != ("null" in f):
            notes.append(f"{path}: Globus {sorted(g)}, Fauxbus {sorted(f)}")
            continue
        if {"list", "empty list"} >= (g | f):
            notes.append(f"{path}: empty on one side")
            continue
        diffs.append(f"{path}: Globus {sorted(g)}, Fauxbus {sorted(f)}")
    return diffs, notes


# ------------------------------------------------------------------ scrubbing

EMAIL = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
UUID_ANYWHERE = re.compile(UUID.pattern.strip("^$"), re.I)
PERSONAL_KEYS = frozenset(
    {
        "name",
        "username",
        "email",
        "organization",
        "description",
        "invite_email_address",
        "preferred_username",
        "given_name",
        "family_name",
        "display_name",
        # The identity provider's display name is your institution
        # ("Example University"), which is who you are, near enough.
        # Its id stays as a placeholder uuid, and that's enough to see
        # which identities share a provider.
        "identity_provider_display_name",
    }
)


class Scrubber:
    """Replace who-you-are with stable placeholders, keeping what-Globus-said.

    Stable means the same UUID becomes the same ``uuid-3`` everywhere in
    the report, so a reader can still see that a membership's
    ``identity_id`` is the userinfo ``sub``, without seeing either.
    Personal free text (names, usernames, emails, descriptions) becomes
    a placeholder that keeps only its length, because "the name was
    empty" can matter and "the name was Andrew" can't.  Everything else,
    including statuses, codes, timestamps and booleans, is kept: that's
    the part of the answer that's about Globus, not about you.
    """

    def __init__(self) -> None:
        self.ids: dict[str, str] = {}
        self.emails: dict[str, str] = {}

    def _id(self, value: str) -> str:
        return self.ids.setdefault(value.lower(), f"uuid-{len(self.ids) + 1}")

    def __call__(self, node: Any, key: str = "") -> Any:
        if isinstance(node, dict):
            return {
                (self._id(k) if UUID.match(str(k)) else k): self(v, str(k))
                for k, v in node.items()
            }
        if isinstance(node, list):
            return [self(item, key) for item in node]
        if isinstance(node, str):
            if key in PERSONAL_KEYS:
                return f"<{key}, {len(node)} chars>"
            # Anywhere else, ids and emails are replaced wherever they
            # sit in the string, not only when they are the whole of it.
            # Error details are prose with ids inside ("Group <uuid> was
            # not found"), and the prose is worth keeping.
            node = UUID_ANYWHERE.sub(lambda m: self._id(m.group()), node)
            return EMAIL.sub(lambda m: self._email(m.group()), node)
        return node

    def _email(self, value: str) -> str:
        return self.emails.setdefault(value.lower(), f"person-{len(self.emails) + 1}@example.org")


# --------------------------------------------------------------------- report


def report(globus: Run, fake: Run, args: argparse.Namespace) -> tuple[dict[str, Any], int]:
    """Print the side-by-side table, and build the scrubbed report document."""
    scrub = Scrubber()
    steps = []
    disagreements = 0
    width = max(len(q.name) for q in globus.questions)
    print(f"\n{'question'.ljust(width)}  {'Globus':>8}  {'Fauxbus':>8}  verdict")
    print(f"{'-' * width}  {'-' * 8}  {'-' * 8}  -------")
    for question in globus.questions:
        theirs = globus.answers[question.name]
        ours = fake.answers.get(question.name, Answer(skipped="not asked"))
        diffs, notes = compare(question, ours, theirs)
        verdict = "skipped" if theirs.skipped and ours.skipped else (
            "DIFFERS" if diffs else "match"
        )
        disagreements += bool(diffs)
        print(f"{question.name.ljust(width)}  {theirs.outcome:>8}  {ours.outcome:>8}  {verdict}")
        for line in diffs:
            print(f"{' ' * width}    ! {line}")
        if args.verbose:
            for line in notes:
                print(f"{' ' * width}    . {line}")
        steps.append(
            {
                "question": question.name,
                "same_world": question.same_world,
                "verdict": verdict,
                "differences": diffs,
                "notes": notes,
                "globus": {
                    "status": theirs.status,
                    "error_code": theirs.error_code,
                    "skipped": theirs.skipped,
                    "body": scrub(theirs.body),
                },
                "fauxbus": {
                    "status": ours.status,
                    "error_code": ours.error_code,
                    "skipped": ours.skipped,
                    "body": scrub(ours.body),
                },
            }
        )
    document = {
        "fauxbus_conformance_report": 1,
        "generated": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "fauxbus": fauxbus.__version__,
        "fauxbus_sdk_contract": fauxbus.SDK_PIN,
        "globus_sdk": globus_sdk.__version__,
        "second_identity": args.second_identity,
        "writes": not args.read_only,
        "disagreements": disagreements,
        "steps": steps,
    }
    return document, disagreements


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Ask real Globus and Fauxbus the same questions; report where they differ.",
    )
    parser.add_argument(
        "--client-id",
        default=os.environ.get("FAUXBUS_CONFORMANCE_CLIENT_ID"),
        help="your Globus native app's client id (or FAUXBUS_CONFORMANCE_CLIENT_ID)",
    )
    parser.add_argument(
        "--second-identity",
        action="store_true",
        help="sign in a second time as another identity of yours, for invite/accept/remove",
    )
    parser.add_argument(
        "--read-only",
        action="store_true",
        help="skip the scratch group entirely; nothing is created",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=None,
        help="where to write the scrubbed report (default: conformance/reports/<time>.json)",
    )
    parser.add_argument("-v", "--verbose", action="store_true", help="also print notes")
    args = parser.parse_args(argv)
    if not args.client_id:
        parser.error("--client-id is required (register a native app at app.globus.org)")
    if globus_sdk.__version__ != fauxbus.SDK_PIN:
        print(
            f"warning: globus-sdk {globus_sdk.__version__} is installed, but Fauxbus's "
            f"contract is {fauxbus.SDK_PIN}.  pip install -e '.[conformance]' to match.",
            file=sys.stderr,
        )

    # One scratch name for both sides, so the two create requests are
    # identical.  Random so two people's runs never collide on Globus.
    scratch_name = f"fauxbus-conformance-{secrets.token_hex(4)}"
    writes = not args.read_only

    globus = run_globus(args.client_id, args.second_identity, scratch_name, writes)
    fake = run_fauxbus(args.client_id, args.second_identity, scratch_name, writes)
    document, disagreements = report(globus, fake, args)

    out = args.out or (
        Path(__file__).parent
        / "reports"
        / f"{dt.datetime.now(dt.UTC).strftime('%Y%m%dT%H%M%SZ')}.json"
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n")
    print(f"\n{disagreements} question(s) where Fauxbus and Globus disagree.")
    print(f"Scrubbed report: {out}")
    print("Read it before you share it; then attach it to an issue at "
          "https://github.com/atmarx/fauxbus/issues")

    for run in (globus, fake):
        if run.cleanup_failed:
            print(f"\n!!! {run.side}: {run.cleanup_failed}", file=sys.stderr)
            return 2
    return 1 if disagreements else 0


if __name__ == "__main__":
    sys.exit(main())
