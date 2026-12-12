"""The conformance seed: real globus-sdk client code against Fauxbus.

This file is the embryo of the two-backend conformance tether from
SPEC.md.  Today it runs against Fauxbus on every CI run; the env-gated
real-service backend arrives with the first recording session.  Nothing
in here monkeypatches the SDK.  Most tests point it at Fauxbus by
base_url; the last section uses only the environment variables the SDK
reads for itself, the way an unmodified app would be pointed.
"""

from __future__ import annotations

import ast
import datetime as dt
import os
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

# The tether's weak point, and the reason for the switch below: with
# globus-sdk absent, `importorskip` deletes this entire file and the run
# still reports green — a suite whose founding claim is "the SDK is the
# contract" quietly testing no SDK at all.  A bare checkout should still
# be runnable, so the skip stays the local default; CI sets
# FAUXBUS_REQUIRE_CONFORMANCE=1 and the missing import becomes a
# collection error instead of a shrug.
if os.environ.get("FAUXBUS_REQUIRE_CONFORMANCE"):
    import globus_sdk
else:
    globus_sdk = pytest.importorskip("globus_sdk")

from conftest import (  # noqa: E402
    ALICE,
    ALICE_GLOBUSID,
    BOB,
    BOB_GLOBUSID,
    CAROL,
    CLIENT_ID,
    CLIENT_SECRET,
    CLOSED,
    DAVE,
    ENDPOINT,
    GATEWAY,
    GROUPS_SCOPE,
    LANDING,
    LAPSED,
    LAPTOP,
    LOGIN_CLIENT,
    LOGIN_REDIRECT,
    LOGIN_SECRET,
    NATIVE_CLIENT,
    POSIX,
    READ,
    READERS,
    TRANSFER_SCOPE,
    UPLOAD,
    WRITERS,
    attempt,
    files,
    guest_seed,
    make_task,
    oidc_seed,
    transfer_seed,
)
from globus_sdk import (  # noqa: E402
    AccessTokenAuthorizer,
    AuthAPIError,
    AuthClient,
    BatchMembershipActions,
    ClientApp,
    ClientCredentialsAuthorizer,
    ConfidentialAppAuthClient,
    GCSAPIError,
    GCSClient,
    GlobusAppConfig,
    GroupPolicies,
    GroupsAPIError,
    GroupsClient,
    GroupsManager,
    GuestCollectionDocument,
    IdentityMap,
    NativeAppAuthClient,
    RefreshTokenAuthorizer,
    TransferAPIError,
    TransferClient,
    UserApp,
    UserCredentialDocument,
)
from globus_sdk.login_flows import CommandLineLoginFlowManager  # noqa: E402

from fauxbus import signing  # noqa: E402
from fauxbus.ids import identity_id_for_token  # noqa: E402
from fauxbus.testing import running_fauxbus  # noqa: E402

# The stated SDK contract version, as one literal.  SPEC.md and README
# both say Fauxbus imitates globus-sdk 4.11.0; pyproject pins it exactly.
# This is the third copy of that fact, and the only one a test can check
# — which is the point.  Keep all three in step when bumping.
CONTRACT_SDK_VERSION = "4.11.0"


def test_installed_sdk_is_the_stated_contract_version():
    """The tether is only honest if the SDK under it is the stated one.

    This is the assertion that was missing on 2026-08-16, when the pin
    read `globus-sdk>=4.8.1,<5` and resolved to 4.9.0.  The suite was
    green, the SPEC said 4.8.1, and CI had been conforming against an
    SDK nobody had named for however long 4.9.0 had been on PyPI.  A
    conformance suite that does not check *which* SDK it conformed to is
    describing a contract it cannot prove it tested.
    """
    assert globus_sdk.__version__ == CONTRACT_SDK_VERSION, (
        f"conformance ran against globus-sdk {globus_sdk.__version__}, but the "
        f"stated contract in SPEC.md and pyproject is {CONTRACT_SDK_VERSION}.  "
        f"Remedy: either reinstall the pinned SDK "
        f"(pip install -e '.[conformance]'), or — if this is a deliberate bump "
        f"— change the pin in pyproject.toml, CONTRACT_SDK_VERSION here, and "
        f"the version named in SPEC.md and README.md, together, in one commit."
    )


def sdk_client(base_url: str, token: str = "t-alice") -> GroupsClient:
    return GroupsClient(base_url=base_url, authorizer=AccessTokenAuthorizer(token))


@pytest.fixture
def client(fx) -> GroupsClient:
    return sdk_client(fx.base_url)


def test_create_get_update_delete_round_trip(client):
    created = client.create_group({"name": "Route 9800", "description": "same stops every run"})
    gid = created["id"]
    assert created["my_memberships"][0]["role"] == "admin"

    fetched = client.get_group(gid, include=["memberships", "child_ids"])
    assert fetched["name"] == "Route 9800"
    assert fetched["child_ids"] == []

    updated = client.update_group(gid, {"name": "Renamed Riders"})
    assert updated["name"] == "Renamed Riders"

    deleted = client.delete_group(gid)
    assert deleted["id"] == gid

    with pytest.raises(GroupsAPIError) as exc:
        client.get_group(gid)
    assert exc.value.http_status == 404
    assert exc.value.code == "NOT_FOUND"


def test_get_my_groups_parses_as_array_response(client):
    client.create_group({"name": "one", "description": ""})
    client.create_group({"name": "two", "description": ""})
    listing = client.get_my_groups()
    assert [g["name"] for g in listing] == ["one", "two"]
    # And the statuses filter goes over the wire as the SDK sends it:
    assert list(client.get_my_groups(statuses="invited")) == []


def test_groups_manager_membership_flow(fx):
    alice = GroupsManager(sdk_client(fx.base_url))
    dave_token = "t-dave"
    dave_id = identity_id_for_token(dave_token)

    gid = alice.create_group("Managed", "via GroupsManager")["id"]
    added = alice.add_member(gid, identity_id_for_token("t-bob"), role="manager")
    assert added["add"][0]["role"] == "manager"

    invited = alice.invite_member(gid, dave_id)
    assert invited["invite"][0]["status"] == "invited"

    dave = GroupsManager(sdk_client(fx.base_url, dave_token))
    accepted = dave.accept_invite(gid, dave_id)
    assert accepted["accept"][0]["status"] == "active"


def test_batch_membership_actions_payload(client):
    gid = client.create_group({"name": "Batchers", "description": ""})["id"]
    batch = BatchMembershipActions()
    batch.add_members([identity_id_for_token("t-bob")])
    batch.invite_members([identity_id_for_token("t-carol")], role="manager")

    result = client.batch_membership_action(gid, batch)
    assert result["add"][0]["status"] == "active"
    assert result["invite"][0]["role"] == "manager"


def recorded_batch_membership_keys() -> set[str]:
    """The long-form membership's key set, read from the SDK's own fixture.

    globus-sdk 4.11.0 shipped the first recording of a batch membership
    response (testing/data/groups/batch_membership_action.py), which
    finally grounds what was SPEC's most prominent PROVISIONAL.  Read
    with ``ast`` for the same reason as ``recorded_task_keys``: importing
    ``globus_sdk.testing`` pulls in ``responses``.  The membership is the
    dict literal carrying ``invite_time``, the one key the short form
    lacks.  Every such literal in the file must agree, or the recording
    itself is inconsistent and this test should say so.
    """
    source = (
        Path(globus_sdk.__file__).parent / "testing/data/groups/batch_membership_action.py"
    ).read_text()
    found: list[set[str]] = []
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Dict):
            keys = {k.value for k in node.keys if isinstance(k, ast.Constant)}
            if "invite_time" in keys:
                found.append(keys)
    assert found, "no membership document in the SDK's batch_membership_action fixture"
    assert all(keys == found[0] for keys in found), found
    return found[0]


def _groups_time(text: str) -> dt.datetime:
    # RECORDED format: six microsecond digits and an explicit +00:00,
    # e.g. "2025-01-14T18:31:12.000000+00:00".  Checked as a string, not
    # just parsed, because a consumer comparing strings would see a
    # difference that fromisoformat() hides.
    assert len(text) == len("2025-01-14T18:31:12.000000+00:00"), text
    assert text.endswith("+00:00") and text[19] == ".", text
    return dt.datetime.fromisoformat(text)


def test_batch_membership_entries_carry_the_recorded_long_form(fx):
    """Invite, then accept and decline: the two verbs 4.11.0 recorded.

    The clock ticks between steps so ``invite_time`` and ``updated``
    can't pass by being equal by accident.  An accepted invitation keeps
    its ``invite_time``, as the recording shows.  ``updated`` moves.
    """
    alice = GroupsManager(sdk_client(fx.base_url))
    gid = alice.create_group("Long Form", "the recorded shape")["id"]
    keys = recorded_batch_membership_keys()
    dave_id = identity_id_for_token("t-dave")
    erin_id = identity_id_for_token("t-erin")

    fx.post("/_fauxbus/tick", {"seconds": 60})
    invited = alice.invite_member(gid, dave_id)["invite"][0]
    alice.invite_member(gid, erin_id)
    assert set(invited) == keys
    invite_time = _groups_time(invited["invite_time"])
    assert invite_time == dt.datetime(1970, 1, 1, 0, 1, tzinfo=dt.UTC)
    assert _groups_time(invited["updated"]) == invite_time
    assert invited["status_reason"] is None
    assert invited["invite_email_address"] == invited["username"]
    assert invited["membership_fields"] == {}

    fx.post("/_fauxbus/tick", {"seconds": 60})
    dave = GroupsManager(sdk_client(fx.base_url, "t-dave"))
    accepted = dave.accept_invite(gid, dave_id)["accept"][0]
    assert set(accepted) == keys
    assert accepted["status"] == "active"
    assert _groups_time(accepted["invite_time"]) == invite_time
    assert _groups_time(accepted["updated"]) == invite_time + dt.timedelta(seconds=60)
    assert accepted["invite_email_address"] == invited["invite_email_address"]

    erin = GroupsManager(sdk_client(fx.base_url, "t-erin"))
    declined = erin.decline_invite(gid, erin_id)["decline"][0]
    assert set(declined) == keys
    assert declined["status"] == "declined"
    assert declined["invite_time"] is not None


def test_batch_membership_long_form_for_verbs_the_recording_does_not_show(fx):
    """Every verb answers the long form.  A membership that was never an
    invitation has null invitation fields (both PROVISIONAL), and
    ``membership_fields`` is what the member stored, not a second copy."""
    alice = GroupsManager(sdk_client(fx.base_url))
    gid = alice.create_group("Long Form", "")["id"]
    bob_id = identity_id_for_token("t-bob")
    added = alice.add_member(gid, bob_id)["add"][0]
    assert set(added) == recorded_batch_membership_keys()
    assert added["invite_time"] is None and added["invite_email_address"] is None

    bob = sdk_client(fx.base_url, "t-bob")
    bob.set_membership_fields(gid, {"department": "Night Shift"})
    promoted = alice.change_role(gid, bob_id, "manager")["change_role"][0]
    assert promoted["membership_fields"] == {"department": "Night Shift"}

    # The short form is untouched where the recording shows it short.
    (group,) = [g for g in bob.get_my_groups() if g["id"] == gid]
    assert set(group["my_memberships"][0]) == {
        "group_id", "identity_id", "username", "role", "status",
    }


def test_group_policies_payload(client):
    gid = client.create_group({"name": "Policied", "description": ""})["id"]
    result = client.set_group_policies(
        gid,
        GroupPolicies(
            is_high_assurance=False,
            group_visibility="authenticated",
            group_members_visibility="members",
            join_requests=True,
            signup_fields=["address1"],
            authentication_assurance_timeout=28800,
        ),
    )
    assert result["group_visibility"] == "authenticated"
    assert result["join_requests"] is True

    fetched = client.get_group_policies(gid)
    assert fetched["signup_fields"] == ["address1"]


def test_preferences_round_trip(client):
    client.set_identity_preferences({"allow_add": False})
    assert client.get_identity_preferences()["allow_add"] is False


def test_membership_fields_round_trip_via_sdk(client):
    # Wire-level coverage existed for this path; what was missing until
    # the pre-v0.1 audit was the SDK's own spelling of it.  Four of the
    # fourteen GroupsClient methods had never been driven through the
    # real SDK — this test and the two below close that gap.
    gid = client.create_group({"name": "Fielded", "description": ""})["id"]
    fields = {"institution": "Drexel", "current_project_name": "root-cellar"}
    # PROVISIONAL downstream: fields are stored and returned as sent.
    assert client.set_membership_fields(gid, fields).data == fields
    assert client.get_membership_fields(gid).data == fields


def test_subscription_admin_verified_via_sdk(fx, client):
    gid = client.create_group({"name": "Verified", "description": ""})["id"]
    sid = "11111111-2222-4333-8444-555555555555"
    doc = client.set_subscription_admin_verified(gid, sid)
    assert doc["id"] == gid
    # The group document doesn't carry the verified id (RECORDED shape
    # omits it), so the state dump is where a test proves it stuck.
    _, state, _ = fx.get("/_fauxbus/state")
    assert state["groups"][gid]["subscription_admin_verified_id"] == sid
    # Clearing is spelled None on the SDK side, null on the wire.
    client.set_subscription_admin_verified(gid, None)
    _, state, _ = fx.get("/_fauxbus/state")
    assert state["groups"][gid]["subscription_admin_verified_id"] is None


def test_get_group_by_subscription_id_via_sdk(fx, client):
    # subscription_id has no write endpoint (true of the real service
    # too — subscriptions come from Globus operations, not the API), so
    # the seed is how a test world gets one.
    sid = "99999999-8888-4777-8666-555555555444"
    gid = "00000000-0000-4000-8000-0000000000aa"
    alice = identity_id_for_token("t-alice")
    fx.post(
        "/_fauxbus/seed",
        {
            "groups": {
                gid: {
                    "name": "Subscribed",
                    "memberships": {alice: {"role": "admin", "status": "active"}},
                    "subscription_id": sid,
                    "subscription_info": {
                        "is_high_assurance": True,
                        "is_baa": False,
                        "connectors": {},
                        "internal_bookkeeping": "must not leak",
                    },
                }
            }
        },
    )
    found = client.get_group_by_subscription_id(sid)
    assert found["group_id"] == gid
    # RECORDED: the endpoint returns the restricted projection only.
    assert found["subscription_info"]["is_high_assurance"] is True
    assert "internal_bookkeeping" not in found["subscription_info"]

    with pytest.raises(GroupsAPIError) as exc:
        client.get_group_by_subscription_id("00000000-0000-4000-8000-00000000dead")
    assert exc.value.http_status == 404


def test_unimplemented_endpoint_raises_loud_501(client):
    with pytest.raises(GroupsAPIError) as exc:
        client.get("/v2/definitely_not_a_thing")
    assert exc.value.http_status == 501
    assert exc.value.code == "NOT_IMPLEMENTED"
    assert "file an issue" in exc.value.message.lower()


def test_sdk_retry_layer_survives_an_injected_429(fx, client):
    """The whole pitch in one test: arm a 429, and the SDK's own retry
    logic — the code you actually ship — sails through it."""
    client.create_group({"name": "Resilient", "description": ""})
    fx.post(
        "/_fauxbus/failures",
        {
            "method": "GET",
            "path": "/v2/groups/my_groups",
            "status": 429,
            "headers": {"Retry-After": "0"},
            "times": 1,
        },
    )
    listing = client.get_my_groups()  # no exception: the retry ate the 429
    assert [g["name"] for g in listing] == ["Resilient"]

    _, armed, _ = fx.get("/_fauxbus/failures")
    assert armed["failures"] == []  # the injected failure was really served


# --------------------------------------------- auth slice A: client_credentials


def confidential_client(base_url: str, secret: str = CLIENT_SECRET):
    return ConfidentialAppAuthClient(CLIENT_ID, secret, base_url=base_url)


def test_client_credentials_grant_drives_end_to_end(registered):
    """The tether's newest strand: real SDK, real grant, real token, real call.

    Nothing is monkeypatched and nothing is hand-assembled.  The SDK
    builds the form POST and the Basic header, Fauxbus mints a token, and
    the same SDK then spends that token against Groups — which is the
    only way to prove the two halves of the fake agree about who the
    caller is.  A response the SDK could parse but whose identity was
    wrong would pass every wire-level test and fail here.
    """
    client = confidential_client(registered.base_url)
    tokens = client.oauth2_client_credentials_tokens(GROUPS_SCOPE)

    # by_resource_server is the SDK's own view of the document, and
    # building it is what would have raised KeyError on a missing
    # 'other_tokens'.
    token_data = tokens.by_resource_server["groups.api.globus.org"]
    assert token_data["token_type"] == "Bearer"
    assert token_data["scope"] == GROUPS_SCOPE

    groups = GroupsClient(
        base_url=registered.base_url,
        authorizer=AccessTokenAuthorizer(token_data["access_token"]),
    )
    created = groups.create_group({"name": "SDK round trip", "description": ""})
    (membership,) = created["my_memberships"]
    assert membership["identity_id"] == CLIENT_ID
    assert membership["username"] == f"{CLIENT_ID}@clients.auth.globus.org"


def test_a_multi_service_grant_lands_in_by_resource_server(registered):
    """The SDK's view of ``other_tokens``, which is the one that matters.

    ``by_resource_server`` folds the primary and every ``other_tokens``
    entry into one dict keyed by service — which is also why the
    PROVISIONAL primary-token rule cannot reach an SDK consumer who looks
    tokens up by name, the way this test does.  Each entry must survive
    ``_convert_token_info_dict``, and the Groups token must still be good
    for a real Groups call.
    """
    tokens = confidential_client(registered.base_url).oauth2_client_credentials_tokens(
        [TRANSFER_SCOPE, GROUPS_SCOPE]
    )
    assert set(tokens.by_resource_server) == {
        "transfer.api.globus.org",
        "groups.api.globus.org",
    }
    assert tokens.by_scopes[TRANSFER_SCOPE]["resource_server"] == "transfer.api.globus.org"
    groups_token = tokens.by_resource_server["groups.api.globus.org"]["access_token"]
    groups = GroupsClient(
        base_url=registered.base_url, authorizer=AccessTokenAuthorizer(groups_token)
    )
    created = groups.create_group({"name": "Two tokens, one call", "description": ""})
    assert created["my_memberships"][0]["identity_id"] == CLIENT_ID


def test_by_scopes_indexes_the_response_too(registered):
    # The SDK offers two views of the same document; both are built from
    # fields Fauxbus has to get right, so both are worth touching.
    tokens = confidential_client(registered.base_url).oauth2_client_credentials_tokens(GROUPS_SCOPE)
    assert tokens.by_scopes[GROUPS_SCOPE]["resource_server"] == "groups.api.globus.org"


def test_client_credentials_authorizer_fetches_its_own_token(registered):
    """The way a service actually uses this grant in production.

    ClientCredentialsAuthorizer takes the confidential client and the
    scopes, then goes and gets a token when the first request needs one
    — no explicit grant call in the consumer's code at all.  If Fauxbus
    only satisfied the explicit path, this is where that would show.
    """
    authorizer = ClientCredentialsAuthorizer(confidential_client(registered.base_url), GROUPS_SCOPE)
    groups = GroupsClient(base_url=registered.base_url, authorizer=authorizer)
    groups.create_group({"name": "Self-serve", "description": ""})
    assert [g["name"] for g in groups.get_my_groups()] == ["Self-serve"]


def test_the_token_endpoints_errors_really_are_that_opaque(registered):
    """Pinning an unflattering fact so a later SDK bump cannot hide it.

    The token endpoint answers RFC 6749's ``{"error": ...}`` body, which
    carries none of the fields GlobusAPIError parses — so ``.code`` and
    ``.message`` come back as None and a consumer is left with the status
    and the raw body.  Fauxbus deliberately does not improve on this (see
    errors.OAuthError): a fake that is kinder than the service hides a
    rough edge the consumer meets in production anyway.  The assertion
    exists because that claim is written in a docstring, and a claim no
    test checks is the kind this project has already shipped three of.
    """
    client = confidential_client(registered.base_url, secret="wrong")
    with pytest.raises(globus_sdk.GlobusAPIError) as exc:
        client.oauth2_client_credentials_tokens(GROUPS_SCOPE)
    assert exc.value.http_status == 401
    assert exc.value.code is None
    assert exc.value.message is None
    assert exc.value.raw_json["error"] == "invalid_client"


# ------------------------------------- auth slice A.2: introspection, revocation


def test_introspection_round_trips_through_the_sdk(registered):
    """The tether on the endpoint whose whole job is being believed.

    A resource server introspects a token to decide whether to serve a
    request. If Fauxbus's document were shaped wrong, the consumer's
    ``data["sub"]`` would be the thing that broke — in their code, at
    runtime, against a fake that had already told them everything was
    fine. So the SDK does the asking here, not urllib.
    """
    client = confidential_client(registered.base_url)
    token = client.oauth2_client_credentials_tokens(GROUPS_SCOPE)["access_token"]

    data = client.oauth2_token_introspect(token)
    assert data["active"] is True
    assert data["sub"] == CLIENT_ID
    assert data["scope"] == GROUPS_SCOPE
    assert data["iss"] == "https://auth.globus.org"
    # The same UUID the Groups half of the fake will report for this
    # caller. Two surfaces, one answer — which is the only thing that
    # makes introspection worth having.
    groups = GroupsClient(
        base_url=registered.base_url, authorizer=AccessTokenAuthorizer(token)
    )
    (membership,) = groups.create_group({"name": "Assayed", "description": ""})[
        "my_memberships"
    ]
    assert membership["identity_id"] == data["sub"]


def test_revoke_then_introspect_is_the_loop_the_sdk_documents(registered):
    """``oauth2_revoke_token``'s own docstring describes this sequence.

    "You can check the 'active' status of the token after revocation if
    you want to confirm that it was revoked" (base_login_client.py,
    4.8.1). A consumer following that advice against Fauxbus has to get
    the same answer it would get against Globus, which means both halves
    have to agree — and they only agree because revocation is world
    state rather than a deletion.
    """
    client = confidential_client(registered.base_url)
    token = client.oauth2_client_credentials_tokens(GROUPS_SCOPE)["access_token"]
    assert client.oauth2_token_introspect(token)["active"] is True

    assert client.oauth2_revoke_token(token)["active"] is False
    assert client.oauth2_token_introspect(token)["active"] is False


def test_introspecting_a_token_the_sdk_never_got_is_not_an_error(registered):
    # RFC 7662 §2.2: inactive is an answer, not a failure. A consumer
    # that wrapped this in try/except would never see the except branch
    # against the real service either.
    data = confidential_client(registered.base_url).oauth2_token_introspect("t-alice")
    assert data["active"] is False


# ------------------------------------------- auth slice B: the OIDC code flow
#
# Every leg the pinned SDK exposes, driven through it.  The one leg it
# cannot drive — a person at the authorize page — is walked by plain
# HTTP between ``oauth2_get_authorize_url`` and
# ``oauth2_exchange_code_for_tokens``, exactly where a browser would be.


def login_client(base_url: str) -> ConfidentialAppAuthClient:
    return ConfidentialAppAuthClient(LOGIN_CLIENT, LOGIN_SECRET, base_url=base_url)


def browser_login(fx, authorize_url: str, account: str = ALICE_GLOBUSID) -> str:
    """Be the browser: follow the SDK's authorize URL to the picker, pick, return the code."""
    status, headers, _ = fx.browse(authorize_url)
    assert status == 302, headers
    request_id = parse_qs(urlsplit(headers["Location"]).query)["request"][0]
    status, headers, _ = fx.browse(
        "/_fauxbus/auth/login", method="POST", form={"request": request_id, "account": account}
    )
    assert status == 302, headers
    callback = parse_qs(urlsplit(headers["Location"]).query)
    return callback["code"][0]


def test_discovery_and_jwk_load_through_the_sdk(oidc):
    client = login_client(oidc.base_url)
    config = client.get_openid_configuration()
    assert config["issuer"] == oidc.base_url
    # get_jwk follows discovery's jwks_uri and decodes keys[0] into a
    # real ``cryptography`` public key — the SDK's own path to verifying.
    key = client.get_jwk(openid_configuration=config, as_pem=True)
    assert key.public_numbers().n == signing.N
    raw = client.get_jwk(openid_configuration=config, as_pem=False)
    assert raw["keys"][0]["kid"] == signing.KID


def test_the_sdks_own_code_flow_ends_in_an_id_token_it_verifies(fx):
    """The whole flow the SDK documents, against a wall-clock world.

    ``decode_id_token`` is the SDK's verifier: it fetches discovery and
    the JWK itself, checks the RS512 signature, the audience, and
    ``exp``/``iat`` against *real* time.  That last check is why this
    world opts into ``signed_token_clock: "wall"`` — on the logical
    clock at zero the token would be from 1970, and the SDK would be
    right to refuse it.  Exactly the trap a broker falls into.
    """
    fx.post(
        "/_fauxbus/seed",
        oidc_seed(fx.base_url, oidc={"issuer": fx.base_url, "signed_token_clock": "wall"}),
    )
    client = login_client(fx.base_url)
    client.oauth2_start_flow(LOGIN_REDIRECT, "openid profile email", state="sdk-state")
    url = client.oauth2_get_authorize_url(query_params={"nonce": "sdk-nonce"})
    assert url.startswith(fx.base_url + "/v2/oauth2/authorize?")

    tokens = client.oauth2_exchange_code_for_tokens(browser_login(fx, url))
    auth_tokens = tokens.by_resource_server["auth.globus.org"]
    assert auth_tokens["scope"] == "openid profile email"
    assert tokens["state"] == "sdk-state"  # the default fixture's echo

    claims = tokens.decode_id_token()
    assert claims["sub"] == ALICE_GLOBUSID
    assert claims["aud"] == LOGIN_CLIENT
    assert claims["nonce"] == "sdk-nonce"
    assert claims["preferred_username"] == "alice@globusid.org"


def test_userinfo_through_the_sdk_matches_the_id_token(fx):
    fx.post(
        "/_fauxbus/seed",
        oidc_seed(fx.base_url, oidc={"issuer": fx.base_url, "signed_token_clock": "wall"}),
    )
    client = login_client(fx.base_url)
    client.oauth2_start_flow(LOGIN_REDIRECT, "openid email")
    tokens = client.oauth2_exchange_code_for_tokens(
        browser_login(fx, client.oauth2_get_authorize_url())
    )
    access = tokens.by_resource_server["auth.globus.org"]["access_token"]
    info = AuthClient(base_url=fx.base_url, authorizer=AccessTokenAuthorizer(access)).userinfo()
    claims = tokens.decode_id_token()
    assert info["sub"] == claims["sub"]
    assert info["identity_set"] == claims["identity_set"]
    assert info["email"] == "alice@example.org"


def test_userinfo_refusals_parse_the_way_the_recorded_fixture_says(oidc):
    """Unlike the token endpoint, these errors DO reach ``.code`` and ``.message``.

    The fixture's metadata says so (``code: UNAUTHORIZED``, ``message:
    "Call must be authenticated"``), and this pins it — the SDK reads the
    JSON:API ``errors`` list in Globus Auth's own error document.
    """
    client = AuthClient(base_url=oidc.base_url, authorizer=AccessTokenAuthorizer("t-alice"))
    with pytest.raises(AuthAPIError) as exc:
        client.userinfo()
    assert exc.value.http_status == 401
    assert exc.value.code == "UNAUTHORIZED"
    assert exc.value.message == "Call must be authenticated"


def test_a_spent_code_fails_through_the_sdk_like_the_recorded_invalid_grant(fx):
    fx.post("/_fauxbus/seed", oidc_seed(fx.base_url))
    client = login_client(fx.base_url)
    client.oauth2_start_flow(LOGIN_REDIRECT, "openid")
    code = browser_login(fx, client.oauth2_get_authorize_url())
    client.oauth2_exchange_code_for_tokens(code)
    with pytest.raises(AuthAPIError) as exc:
        client.oauth2_exchange_code_for_tokens(code)
    assert exc.value.http_status == 401
    assert exc.value.raw_json == {
        "error": "invalid_grant",
        "error_description": "that authorization code has already been redeemed; codes are one-use.",
    }


# ------------------------------------- transfer: endpoint_manager task monitoring
#
# The consumer this slice was built for is a poller (Root Cellar's
# globus_watch), and the tests below call the SDK exactly the way it
# does: a confidential client, ClientCredentialsAuthorizer for the
# Transfer scope, one base_url for Auth and Transfer both, and the
# paginated endpoint_manager_* calls with the same arguments.  If the
# consumer's own code changes shape, these should change with it.


def watcher(base_url: str) -> TransferClient:
    """``SdkTaskSource._tc``, verbatim but for the names."""
    auth = ConfidentialAppAuthClient(CLIENT_ID, CLIENT_SECRET, base_url=base_url)
    authorizer = ClientCredentialsAuthorizer(auth, TRANSFER_SCOPE)
    return TransferClient(authorizer=authorizer, base_url=base_url)


def recorded_task_keys() -> set[str]:
    """The task document's key set, read out of the SDK's own fixture source.

    Read with ``ast`` rather than imported, because importing
    ``globus_sdk.testing`` pulls in ``responses``, which the conformance
    extra does not install and which Fauxbus has no other use for.  The
    document is the dict literal whose ``DATA_TYPE`` is ``"task"``; its
    keys are string constants even where its values are f-strings.
    """
    source = (
        Path(globus_sdk.__file__).parent
        / "testing/data/transfer/endpoint_manager_task_list.py"
    ).read_text()
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Dict):
            pairs = {
                k.value: v
                for k, v in zip(node.keys, node.values, strict=True)
                if isinstance(k, ast.Constant)
            }
            data_type = pairs.get("DATA_TYPE")
            if isinstance(data_type, ast.Constant) and data_type.value == "task":
                return set(pairs)
    raise AssertionError("no task document in the SDK's endpoint_manager_task_list fixture")


# A logical clock seeded to a real second, the way a consumer comparing
# against its own ``now`` has to (SPEC: introspection's "seed the clock"
# advice, which Transfer's timestamps need just as much).
NOON = dt.datetime(2026, 10, 14, 12, 0, 0, tzinfo=dt.UTC)


@pytest.fixture
def watched(fx):
    status, doc, _ = fx.post("/_fauxbus/seed", transfer_seed(clock=int(NOON.timestamp())))
    assert status == 200, doc
    return fx


def test_task_documents_carry_the_recorded_key_set(watched):
    make_task(watched, status="SUCCEEDED")
    tc = watcher(watched.base_url)
    (doc,) = tc.endpoint_manager_task_list(filter_endpoint=LANDING, filter_status="SUCCEEDED")
    assert set(doc) == recorded_task_keys()
    assert set(tc.endpoint_manager_get_task(doc["task_id"]).data) == recorded_task_keys()


def test_the_consumers_poll_runs_unmodified(watched):
    """globus_watch's three calls, with its arguments, against a world in motion.

    The window is a datetime pair, which the SDK turns into
    ``"<start>,<end>"`` with ``isoformat(timespec="seconds")``;
    filter_status is a tuple, which it comma-joins.  Fauxbus parsing both
    correctly is what this test proves, because a mismatch in either
    would return the wrong tasks rather than an error.
    """
    before = make_task(watched, status="SUCCEEDED")  # completes at NOON, outside
    watched.post("/_fauxbus/tick", {"seconds": 3600})
    done = make_task(watched, files=files(3, size=1000), duration=60)
    failed = make_task(watched, files=files(5))
    watched.post(f"/_fauxbus/transfer/tasks/{failed['task_id']}",
                 {"status": "FAILED", "files_succeeded": 2})
    running = make_task(watched, duration=10_000)
    paused = make_task(watched, status="INACTIVE")
    outbound = make_task(watched, source_endpoint_id=LANDING, destination_endpoint_id=LAPTOP,
                         status="SUCCEEDED")
    watched.post("/_fauxbus/tick", {"seconds": 120})  # `done` finishes at +3660

    tc = watcher(watched.base_url)
    now = NOON + dt.timedelta(seconds=3720)
    since = NOON + dt.timedelta(minutes=30)
    terminal = [
        dict(t)
        for t in tc.paginated.endpoint_manager_task_list(
            filter_endpoint=LANDING,
            filter_endpoint_use="destination",
            filter_status=("SUCCEEDED", "FAILED"),
            filter_completion_time=(since, now),
            query_params={"limit": 1000},
        ).items()
    ]
    active = [
        dict(t)
        for t in tc.paginated.endpoint_manager_task_list(
            filter_endpoint=LANDING,
            filter_endpoint_use="destination",
            filter_status=("ACTIVE", "INACTIVE"),
            query_params={"limit": 1000},
        ).items()
    ]
    assert [t["task_id"] for t in terminal] == [done["task_id"], failed["task_id"]]
    assert before["task_id"] not in {t["task_id"] for t in terminal}
    assert outbound["task_id"] not in {t["task_id"] for t in terminal + active}
    assert {t["task_id"] for t in active} == {running["task_id"], paused["task_id"]}

    # The fields globus_watch._sight reads, parsed the way it parses them.
    finished = terminal[0]
    assert dt.datetime.fromisoformat(finished["completion_time"]) == NOON + dt.timedelta(
        seconds=3660
    )
    assert finished["owner_id"] == ALICE
    assert (finished["files_transferred"], finished["bytes_transferred"]) == (3, 3000)
    assert finished["faults"] == 0

    rows = [dict(r) for r in tc.paginated.endpoint_manager_task_successful_transfers(
        done["task_id"]).items()]
    assert [r["destination_path"] for r in rows] == [
        "/landing/proj-a/f0000.dat", "/landing/proj-a/f0001.dat", "/landing/proj-a/f0002.dat",
    ]
    # The three fields globus_watch._read stores beside the path.
    assert {(r["size"], r["checksum_algorithm"]) for r in rows} == {(1000, "sha256")}
    assert rows[0]["checksum"] == f"{0:064x}"


def test_last_key_pagination_really_pages_through_the_sdk(watched):
    made = []
    for _ in range(5):
        made.append(make_task(watched, status="SUCCEEDED")["task_id"])
        watched.post("/_fauxbus/tick", {"seconds": 1})
    paginator = watcher(watched.base_url).paginated.endpoint_manager_task_list(
        filter_endpoint=LANDING, filter_status="SUCCEEDED", query_params={"limit": 2}
    )
    pages = list(paginator.pages())
    assert [len(p["DATA"]) for p in pages] == [2, 2, 1]
    assert [t["task_id"] for p in pages for t in p] == list(reversed(made))


def test_next_marker_pagination_really_pages_through_the_sdk(watched):
    task = make_task(watched, status="SUCCEEDED", files=files(250))
    paginator = watcher(watched.base_url).paginated.endpoint_manager_task_successful_transfers(
        task["task_id"]
    )
    pages = list(paginator.pages())
    assert [len(p["DATA"]) for p in pages] == [100, 100, 50]
    paths = [r["destination_path"] for p in pages for r in p]
    assert len(set(paths)) == 250


def test_permission_denied_parses_like_the_recorded_document(watched):
    """``.code`` and ``.message`` from Transfer's own dialect.

    The client holds activity_monitor on LAPSED, whose subscription is
    gone — the roles-go-inactive rule, met through the SDK.
    """
    tc = watcher(watched.base_url)
    with pytest.raises(TransferAPIError) as exc:
        tc.endpoint_manager_task_list(filter_endpoint=LAPSED, filter_status="SUCCEEDED")
    assert exc.value.http_status == 403
    assert exc.value.code == "PermissionDenied"
    assert "not subscribed" in exc.value.message
    assert exc.value.raw_json["resource"] == "/v0.10/endpoint_manager/task_list"
    assert exc.value.request_id == exc.value.raw_json["request_id"]


def test_an_unbuilt_transfer_route_is_a_loud_501_through_the_sdk(watched):
    task = make_task(watched)
    with pytest.raises(TransferAPIError) as exc:
        watcher(watched.base_url).endpoint_manager_task_event_list(task["task_id"])
    assert exc.value.http_status == 501
    assert exc.value.code == "NOT_IMPLEMENTED"
    assert "file an issue" in exc.value.message.lower()


def test_sdk_retries_through_an_injected_429_on_the_task_list(watched):
    make_task(watched)
    watched.post(
        "/_fauxbus/failures",
        {
            "method": "GET",
            "path": "/v0.10/endpoint_manager/task_list",
            "status": 429,
            "headers": {"Retry-After": "0"},
            "times": 1,
        },
    )
    tasks = list(watcher(watched.base_url).endpoint_manager_task_list(
        filter_endpoint=LANDING, filter_status="ACTIVE"))
    assert len(tasks) == 1
    _, armed, _ = watched.get("/_fauxbus/failures")
    assert armed["failures"] == []


def test_an_injected_failure_reaches_the_consumer_as_a_transfer_error(watched):
    """Fail on demand, in Transfer's own words, on the file-list call.

    The failure a poller must survive is the one this arms: a task whose
    successful-transfer list will not read.  The armed body is Transfer's
    recorded error shape, so the SDK parses it exactly as it would the
    real thing.
    """
    task = make_task(watched, status="SUCCEEDED")
    path = f"/v0.10/endpoint_manager/task/{task['task_id']}/successful_transfers"
    watched.post(
        "/_fauxbus/failures",
        {
            "method": "GET",
            "path": path,
            "status": 404,
            "body": {"code": "TaskNotFound", "message": "gone", "request_id": "injected1",
                     "resource": path},
            "times": 1,
        },
    )
    tc = watcher(watched.base_url)
    with pytest.raises(TransferAPIError) as exc:
        list(tc.paginated.endpoint_manager_task_successful_transfers(task["task_id"]).items())
    assert (exc.value.http_status, exc.value.code) == (404, "TaskNotFound")
    # Disarmed after one use: the next poll reads it.
    rows = list(tc.paginated.endpoint_manager_task_successful_transfers(task["task_id"]).items())
    assert len(rows) == 2


# ------------------------------------------- drop-in: pointed by environment
#
# Everything above hands the SDK a ``base_url``.  An app under test does
# not: it builds its clients the way production does, and the only
# thing a test may change is configuration.  globus-sdk reads
# ``GLOBUS_SDK_SERVICE_URL_<SERVICE>`` when a client is built, ahead of
# any environment name, so three variables move an unmodified app from
# Globus to Fauxbus.  Every client below is built without a base_url.
# These tests are the login shim's acceptance harness: each later step
# of that milestone has to pass through here.


@pytest.fixture
def pointed(fx, monkeypatch):
    """The SDK aimed at Fauxbus by environment alone, as an app under test would be."""
    for service in ("AUTH", "GROUPS", "TRANSFER"):
        monkeypatch.setenv(f"GLOBUS_SDK_SERVICE_URL_{service}", fx.base_url + "/")
    return fx


def test_the_environment_alone_points_every_client_at_fauxbus(pointed):
    """The precondition for this whole section, checked before a request leaves.

    Every base is the bare server root, Groups included.  Each
    ``GroupsClient`` path in 4.8.1 already starts with ``/v2/``, so a
    ``/v2/`` suffix on the variable sends ``/v2/v2/groups``: a 501 here,
    a 404 at Globus.  SPEC's plan said the suffix was needed until this
    test was written; it is not.  If a future SDK stops honouring these
    variables, this fails first, rather than a later test quietly
    reaching for the real service.
    """
    root = pointed.base_url + "/"
    assert AuthClient().base_url == root
    assert ConfidentialAppAuthClient(LOGIN_CLIENT, LOGIN_SECRET).base_url == root
    assert GroupsClient().base_url == root
    assert TransferClient().base_url == root


def sign_in(fx, account: str, scopes: str):
    """A person signs in to the login client; returns the SDK's token response.

    The app's half is unmodified SDK code with no base_url, so the
    authorize URL it builds comes from the environment.  The browser's
    half is ``browser_login``.
    """
    client = ConfidentialAppAuthClient(LOGIN_CLIENT, LOGIN_SECRET)
    client.oauth2_start_flow(LOGIN_REDIRECT, scopes)
    url = client.oauth2_get_authorize_url()
    assert url.startswith(fx.base_url + "/v2/oauth2/authorize?")
    return client.oauth2_exchange_code_for_tokens(browser_login(fx, url, account))


def groups_as(tokens) -> GroupsClient:
    access = tokens.by_resource_server["groups.api.globus.org"]["access_token"]
    return GroupsClient(authorizer=AccessTokenAuthorizer(access))


def test_a_person_signs_in_and_groups_sees_that_person(pointed):
    """One login, two services: the Groups token acts as whoever signed in.

    The ID token says who the person is; the Groups token, minted by the
    same exchange and delivered in ``other_tokens``, must act as that
    same identity.  A fake that let the two disagree would pass every
    test written against one service at a time.
    """
    pointed.post(
        "/_fauxbus/seed",
        oidc_seed(pointed.base_url, oidc={"issuer": pointed.base_url, "signed_token_clock": "wall"}),
    )
    tokens = sign_in(pointed, ALICE_GLOBUSID, f"openid profile email {GROUPS_SCOPE}")
    claims = tokens.decode_id_token()

    created = groups_as(tokens).create_group({"name": "Alice's lab", "description": ""})
    (me,) = created["my_memberships"]
    assert me["identity_id"] == claims["sub"] == ALICE_GLOBUSID


def test_group_gated_login_the_test_decides_who_is_in(pointed):
    """The story most consumers want: "let them in if they're in the group."

    The app checks membership with the signed-in person's own Groups
    token, the way a real app does.  The test decides the answer by
    changing the membership, here with alice's token through
    ``GroupsManager``, and the app sees the change on its next check.
    """
    pointed.post("/_fauxbus/seed", oidc_seed(pointed.base_url))
    scopes = f"openid {GROUPS_SCOPE}"
    alice = groups_as(sign_in(pointed, ALICE_GLOBUSID, scopes))
    bob = groups_as(sign_in(pointed, BOB_GLOBUSID, scopes))
    gid = alice.create_group({"name": "Allowed in", "description": ""})["id"]

    def bob_is_in() -> bool:
        return gid in {g["id"] for g in bob.get_my_groups()}

    assert not bob_is_in()
    GroupsManager(alice).add_member(gid, BOB_GLOBUSID)
    assert bob_is_in()
    GroupsManager(alice).remove_member(gid, BOB_GLOBUSID)
    assert not bob_is_in()


def test_the_sdks_own_client_app_runs_unmodified(pointed):
    """``ClientApp``, the SDK's 4.x shape for a service, fetches its own tokens.

    Nothing here asks for a token by hand.  The app works out which
    scopes its clients need, asks Fauxbus's token endpoint for them, and
    calls Transfer and Groups with what comes back.  The one setting is
    ``token_storage="memory"``: the default writes tokens under
    ``~/.globus``, which no test should do, and it changes nothing on
    the wire.
    """
    pointed.post("/_fauxbus/seed", transfer_seed(clock=int(NOON.timestamp())))
    make_task(pointed, status="SUCCEEDED")
    app = ClientApp(
        "fauxbus-conformance",
        client_id=CLIENT_ID,
        client_secret=CLIENT_SECRET,
        config=GlobusAppConfig(token_storage="memory"),
    )

    (task,) = TransferClient(app=app).endpoint_manager_task_list(filter_endpoint=LANDING)
    assert task["status"] == "SUCCEEDED"
    created = GroupsClient(app=app).create_group({"name": "Service-owned", "description": ""})
    assert created["my_memberships"][0]["identity_id"] == CLIENT_ID

    # And the tokens were really fetched from here, one per service.
    _, state, _ = pointed.get("/_fauxbus/state")
    assert sorted(t["resource_server"] for t in state["tokens"].values()) == [
        "groups.api.globus.org",
        "transfer.api.globus.org",
    ]


# ------------------------------------- login shim step 2: native-app clients
#
# Most apps built on Globus login are native apps: CLIs and notebooks
# that cannot keep a secret.  They identify themselves by client id
# alone, prove the login is theirs with PKCE, and with no redirect URI
# of their own send the browser to the auth service's ``/v2/web/auth-code``
# page, where a person copies the code back into the app.  Every app
# here is unmodified SDK code, pointed at Fauxbus by environment only.


def test_the_sdks_native_app_flow_runs_unmodified(pointed):
    """``NativeAppAuthClient``: client id, PKCE, the auth-code page, no secret anywhere.

    The browser leg reads the code off the redirect's ``Location`` —
    the page itself is for a person, and a test has no business
    scraping it.  The app then revokes its token the way a CLI's logout
    does: by client id alone, which RFC 7009 permits a public client.
    """
    pointed.post(
        "/_fauxbus/seed",
        oidc_seed(pointed.base_url, oidc={"issuer": pointed.base_url, "signed_token_clock": "wall"}),
    )
    app = NativeAppAuthClient(NATIVE_CLIENT)
    app.oauth2_start_flow(f"openid profile {GROUPS_SCOPE}")
    url = app.oauth2_get_authorize_url()
    # The SDK chose the redirect, from the environment's base URL.
    redirect_uri = parse_qs(urlsplit(url).query)["redirect_uri"][0]
    assert redirect_uri == pointed.base_url + "/v2/web/auth-code"

    tokens = app.oauth2_exchange_code_for_tokens(browser_login(pointed, url))
    claims = tokens.decode_id_token()
    assert claims["sub"] == ALICE_GLOBUSID and claims["aud"] == NATIVE_CLIENT
    created = groups_as(tokens).create_group({"name": "Made from a CLI", "description": ""})
    assert created["my_memberships"][0]["identity_id"] == ALICE_GLOBUSID

    access = tokens.by_resource_server["groups.api.globus.org"]["access_token"]
    app.oauth2_revoke_token(access)
    assert confidential_client(pointed.base_url).oauth2_token_introspect(access)["active"] is False


def test_the_sdks_user_app_runs_unmodified(pointed):
    """``UserApp``, the SDK's 4.x shape for an app a person runs, logs in through Fauxbus.

    The one thing replaced is the person at the terminal.  The SDK's own
    ``CommandLineLoginFlowManager`` prints a URL and reads a code from
    stdin; this subclass hands the URL to the browser leg and returns the
    code it comes back with.  Everything else — scope resolution, PKCE,
    the exchange, the ID-token check that pins the app to one identity,
    the Groups call — is the SDK's, and runs as shipped.
    """
    pointed.post(
        "/_fauxbus/seed",
        oidc_seed(pointed.base_url, oidc={"issuer": pointed.base_url, "signed_token_clock": "wall"}),
    )

    class BrowserInTheTest(CommandLineLoginFlowManager):
        def print_authorize_url(self, authorize_url: str) -> None:
            self.authorize_url = authorize_url

        def prompt_for_code(self) -> str:
            return browser_login(pointed, self.authorize_url)

    app = UserApp(
        "fauxbus-conformance",
        client_id=NATIVE_CLIENT,
        config=GlobusAppConfig(token_storage="memory", login_flow_manager=BrowserInTheTest),
    )
    gid = GroupsClient(app=app).create_group({"name": "UserApp's group", "description": ""})["id"]
    assert gid in {g["id"] for g in GroupsClient(app=app).get_my_groups()}

    # One login served both calls, and its tokens are alice's, minted for
    # the native client — not for any confidential stand-in.
    _, state, _ = pointed.get("/_fauxbus/state")
    issued = list(state["tokens"].values())
    assert {t["client_id"] for t in issued} == {NATIVE_CLIENT}
    assert len(state["authorization_codes"]) == 1


# --------------------------------------- login shim step 3: refresh tokens
#
# The proof this step exists for: an app holding a refresh token outlives
# its access token's expiry with no person present.  It runs against a
# server with ``--require-issued-tokens``, the only posture where an
# expired token is refused at all, and the clock is moved by ``tick``.
#
# Worth knowing before reading these: the SDK does *not* notice the
# expiry itself.  It computes ``expires_at_seconds`` from its own wall
# clock (``time.time() + expires_in``), and a logical tick does not move
# that.  What it notices is the 401 — its retry layer hands that to the
# authorizer's ``handle_missing_authorization``, which drops the token,
# refreshes, and retries.  That is the same path a real app takes when a
# token is revoked or expires early, which makes it the better one to
# prove anyway.

GROUPS_RS = "groups.api.globus.org"


@pytest.fixture
def strict_pointed(strict, monkeypatch):
    """The strict server, seeded for logins, with the SDK aimed at it by environment."""
    status, doc, _ = strict.post(
        "/_fauxbus/seed",
        oidc_seed(strict.base_url, oidc={"issuer": strict.base_url, "signed_token_clock": "wall"}),
    )
    assert status == 200, doc
    for service in ("AUTH", "GROUPS", "TRANSFER"):
        monkeypatch.setenv(f"GLOBUS_SDK_SERVICE_URL_{service}", strict.base_url + "/")
    return strict


def test_a_refresh_token_authorizer_outlives_its_access_token(strict_pointed):
    """``NativeAppAuthClient`` with ``refresh_tokens=True``, then a tick past expiry.

    The call after the tick is refused, the SDK refreshes, and the retry
    succeeds as the same person — all inside one ``get_my_groups``.
    """
    fx = strict_pointed
    app = NativeAppAuthClient(NATIVE_CLIENT)
    app.oauth2_start_flow(GROUPS_SCOPE, refresh_tokens=True)
    tokens = app.oauth2_exchange_code_for_tokens(browser_login(fx, app.oauth2_get_authorize_url()))
    data = tokens.by_resource_server[GROUPS_RS]
    assert data["refresh_token"]

    refreshed = []
    groups = GroupsClient(
        authorizer=RefreshTokenAuthorizer(
            data["refresh_token"],
            app,
            access_token=data["access_token"],
            expires_at=data["expires_at_seconds"],
            on_refresh=refreshed.append,
        )
    )
    gid = groups.create_group({"name": "Before the tick", "description": ""})["id"]
    assert refreshed == []

    fx.post("/_fauxbus/tick", {"seconds": 172801})
    assert gid in {g["id"] for g in groups.get_my_groups()}

    (response,) = refreshed
    assert response.by_resource_server[GROUPS_RS]["refresh_token"] == data["refresh_token"]
    _, state, _ = fx.get("/_fauxbus/state")
    minted = state["tokens"][response.by_resource_server[GROUPS_RS]["access_token"]]
    assert (minted["grant_type"], minted["identity_id"]) == ("refresh_token", ALICE_GLOBUSID)


def test_the_sdks_user_app_keeps_working_past_expiry(strict_pointed):
    """``UserApp`` with ``request_refresh_tokens=True``: one login, then no person at all.

    The app's own storage saves what each refresh returns.  If that
    response lacked ``refresh_token``, storage would overwrite the saved
    one with None — so the second tick below, which needs a second
    refresh, is what proves the response carried it.
    """
    fx = strict_pointed
    logins = []

    class BrowserInTheTest(CommandLineLoginFlowManager):
        def print_authorize_url(self, authorize_url: str) -> None:
            self.authorize_url = authorize_url

        def prompt_for_code(self) -> str:
            logins.append(self.authorize_url)
            return browser_login(fx, self.authorize_url)

    app = UserApp(
        "fauxbus-conformance",
        client_id=NATIVE_CLIENT,
        config=GlobusAppConfig(
            token_storage="memory",
            login_flow_manager=BrowserInTheTest,
            request_refresh_tokens=True,
        ),
    )
    groups = GroupsClient(app=app)
    gid = groups.create_group({"name": "Long-running", "description": ""})["id"]
    for _ in range(2):
        fx.post("/_fauxbus/tick", {"seconds": 172801})
        assert gid in {g["id"] for g in groups.get_my_groups()}

    assert len(logins) == 1  # nobody signed in again
    _, state, _ = fx.get("/_fauxbus/state")
    grants = sorted(t["grant_type"] for t in state["tokens"].values())
    assert grants.count("refresh_token") == 2


# ------------------------------------ login shim step 4: fauxbus.testing
#
# The milestone's acceptance test, written the way a consumer would write
# it: the harness starts everything, nothing here has a base_url, and the
# test decides who signs in, when tokens expire, and which call fails.


def harness_seed() -> dict:
    """The conftest world, minus its issuer: the harness supplies that."""
    doc = oidc_seed("placeholder")
    del doc["oidc"]
    return doc


def test_a_native_app_logs_in_through_the_harness_in_five_lines():
    with running_fauxbus(seed=harness_seed()) as fb:
        app = NativeAppAuthClient(NATIVE_CLIENT)
        app.oauth2_start_flow("openid")
        code = fb.login(app.oauth2_get_authorize_url(), ALICE_GLOBUSID).code
        tokens = app.oauth2_exchange_code_for_tokens(code)
        # decode_id_token verifies against real time, which is why the
        # harness defaults its signed-token clock to the wall.
        assert tokens.decode_id_token()["sub"] == ALICE_GLOBUSID


def test_a_web_app_gets_its_own_state_back_through_the_harness():
    with running_fauxbus(seed=harness_seed()) as fb:
        app = ConfidentialAppAuthClient(LOGIN_CLIENT, LOGIN_SECRET)
        app.oauth2_start_flow(LOGIN_REDIRECT, "openid", state="csrf-check")
        login = fb.login(app.oauth2_get_authorize_url(), BOB_GLOBUSID)
        assert login.state == "csrf-check"
        tokens = app.oauth2_exchange_code_for_tokens(login.code)
        assert tokens.decode_id_token()["sub"] == BOB_GLOBUSID


def test_user_app_outlives_its_tokens_and_survives_a_failure_with_nobody_at_the_keyboard():
    """The acceptance test: an unmodified ``UserApp``, the test driving all three levers."""
    with running_fauxbus(seed=harness_seed(), require_issued_tokens=True) as fb:
        app = UserApp(
            "fauxbus-conformance",
            client_id=NATIVE_CLIENT,
            config=GlobusAppConfig(
                token_storage="memory",
                login_flow_manager=fb.login_flow_manager(ALICE_GLOBUSID),
                request_refresh_tokens=True,
            ),
        )
        groups = GroupsClient(app=app)
        gid = groups.create_group({"name": "Long-running", "description": ""})["id"]

        # Who signed in: the test said alice.
        state = fb.state()
        assert {t["identity_id"] for t in state["tokens"].values()} == {ALICE_GLOBUSID}

        # When tokens expire: past this tick the app's token is dead, and
        # it refreshes without another login.
        fb.tick(172801)
        assert gid in {g["id"] for g in groups.get_my_groups()}
        state = fb.state()
        assert len(state["authorization_codes"]) == 1
        assert "refresh_token" in {t["grant_type"] for t in state["tokens"].values()}

        # Which call fails: this one, as the app's own exception.
        rule = fb.fail("/v2/groups/my_groups", 403, body={"code": "FORBIDDEN"})
        with pytest.raises(GroupsAPIError) as caught:
            groups.get_my_groups()
        assert caught.value.http_status == 403
        fb.clear_failures(rule)
        assert gid in {g["id"] for g in groups.get_my_groups()}


def test_the_harness_points_the_sdk_and_takes_it_back(monkeypatch):
    """The other half of pointing: outside the block, the SDK is not aimed here."""
    monkeypatch.delenv("GLOBUS_SDK_SERVICE_URL_GROUPS", raising=False)
    with running_fauxbus() as fb:
        assert GroupsClient().base_url == fb.url + "/"
    assert "fauxbus" not in GroupsClient().base_url and "127.0.0.1" not in GroupsClient().base_url


# --------------------------------------- login shim step 5: identities lookup
#
# Two consumers of ``GET /v2/api/identities``, both unmodified: the plain
# ``get_identities`` call, and ``IdentityMap``, which is how most apps
# actually reach it — hand it a pile of ids and usernames, then index it
# by either.  The story is the one SPEC names: an app that shows names,
# and adds group members by username.


def auth_as(tokens) -> AuthClient:
    access = tokens.by_resource_server["auth.globus.org"]["access_token"]
    return AuthClient(authorizer=AccessTokenAuthorizer(access))


@pytest.fixture
def signed_in(pointed):
    """Alice, signed in to the login client with an Auth token and a Groups one."""
    status, doc, _ = pointed.post("/_fauxbus/seed", oidc_seed(pointed.base_url))
    assert status == 200, doc
    return sign_in(pointed, ALICE_GLOBUSID, f"openid profile email {GROUPS_SCOPE}")


def test_get_identities_answers_like_the_recorded_fixture(signed_in):
    auth = auth_as(signed_in)
    by_name = auth.get_identities(usernames=["bob@globusid.org", "nobody@example.org"])
    (bob,) = by_name  # the response iterates its records, per the SDK docstring
    assert bob["id"] == BOB_GLOBUSID
    assert bob["status"] == "used"
    by_id = auth.get_identities(ids=[BOB_GLOBUSID])
    assert by_id.data == by_name.data


def test_adding_a_member_by_username_shows_their_name(signed_in):
    """The whole story, through four unmodified SDK objects.

    Alice types a colleague's username; the app resolves it with an
    IdentityMap, adds the identity to her group by UUID, and renders the
    member list by name through the same map.  The last assertion is
    the one the Groups fix exists for: the membership and the lookup
    name bob the same way.
    """
    auth, groups = auth_as(signed_in), groups_as(signed_in)
    names = IdentityMap(auth, ["bob@globusid.org"])
    bob_id = names["bob@globusid.org"]["id"]

    manager = GroupsManager(groups)
    group = manager.create_group("Alice's lab", "")
    manager.add_member(group["id"], bob_id)

    members = groups.get_group(group["id"], include="memberships")["memberships"]
    for m in members:
        names.add(m["identity_id"])
    shown = sorted(names[m["identity_id"]]["name"] for m in members)
    assert shown == ["Alice Example", "Bob Example"]
    assert {m["username"] for m in members} == {"alice@globusid.org", "bob@globusid.org"}


def test_an_unknown_identity_is_a_keyerror_in_the_identity_map(signed_in):
    """What IdentityMap's own docstring tells apps to expect for "no such identity"."""
    names = IdentityMap(auth_as(signed_in), ["nobody@example.org"])
    with pytest.raises(KeyError):
        names["nobody@example.org"]
    assert names.get("nobody@example.org") is None


def test_lookup_refusals_parse_as_auth_errors(signed_in):
    auth = auth_as(signed_in)
    # The SDK logs "Expecting an error" when handed both; it gets one.
    with pytest.raises(AuthAPIError) as exc:
        auth.get_identities(ids=[BOB_GLOBUSID], usernames=["bob@globusid.org"])
    assert (exc.value.http_status, exc.value.code) == (400, "BAD_REQUEST")
    # A registered client is an identity Fauxbus can name but not describe.
    with pytest.raises(AuthAPIError) as exc:
        auth.get_identities(ids=[LOGIN_CLIENT])
    assert exc.value.http_status == 501



# ------------------------------- guest collections and permissions (0.6.0)
#
# Root Cellar's ask of 2026-10-15 and 2026-11-09, called the way its
# workspace provisioner calls it: a confidential client takes a GCS
# token for the endpoint (with the mapped collection's data_access
# underneath) and a Transfer token, then GCSClient finds the mapped
# collection, finds or makes its user credential, lists the guest
# collections already there, and makes one per workspace; TransferClient
# rules a group onto it.  The only line a real consumer has to add is
# the base_url assignment in ``manager`` — see gcs_api's docstring for
# why GCSClient's constructor cannot take a plain-HTTP address.


def manager(base_url: str, mapped: str = UPLOAD) -> GCSClient:
    """The provisioner's GCSClient, its scope built by the SDK's own helpers."""
    scope = GCSClient.get_gcs_endpoint_scopes(ENDPOINT).manage_collections.with_dependency(
        GCSClient.get_gcs_collection_scopes(mapped).data_access
    )
    auth = ConfidentialAppAuthClient(CLIENT_ID, CLIENT_SECRET, base_url=base_url)
    client = GCSClient(
        "fauxbus.invalid", authorizer=ClientCredentialsAuthorizer(auth, scope)
    )
    client.base_url = f"{base_url}/gcs/{ENDPOINT}/api/"
    return client


def as_person(base_url: str, token: str) -> GCSClient:
    client = GCSClient("fauxbus.invalid", authorizer=AccessTokenAuthorizer(token))
    client.base_url = f"{base_url}/gcs/{ENDPOINT}/api/"
    return client


def provision(gcs: GCSClient, tc: TransferClient, mapped: str, container: str,
              group: str, permissions: str) -> str:
    """One workspace's guest collection, the provisioner's sequence verbatim but for names."""
    mapped_doc = gcs.get_collection(mapped).data
    assert mapped_doc["allow_guest_collections"] and mapped_doc["collection_type"] == "mapped"
    gateway = mapped_doc["storage_gateway_id"]
    creds = list(gcs.get_user_credential_list(storage_gateway=gateway))
    if creds:
        cred_id = creds[0]["id"]
    else:
        cred_id = gcs.create_user_credential(
            UserCredentialDocument(
                identity_id=CLIENT_ID, connector_id=POSIX, username="rcsvc",
                storage_gateway_id=gateway,
            )
        ).data["id"]
    existing = {
        c["collection_base_path"]: c["id"]
        for c in gcs.paginated.get_collection_list(
            mapped_collection_id=mapped, filter="guest_collections"
        ).items()
    }
    if f"/{container}/" in existing:
        return existing[f"/{container}/"]
    guest = gcs.create_collection(
        GuestCollectionDocument(
            display_name=f"workspace {container}",
            identity_id=CLIENT_ID,
            mapped_collection_id=mapped,
            user_credential_id=cred_id,
            collection_base_path=f"/{container}/",
            additional_fields={"storage_gateway_id": gateway},
        )
    ).data
    tc.add_endpoint_acl_rule(
        guest["id"],
        {"DATA_TYPE": "access", "principal_type": "group", "principal": group,
         "path": "/", "permissions": permissions},
    )
    return guest["id"]


@pytest.fixture
def guested(fx):
    status, doc, _ = fx.post("/_fauxbus/seed", guest_seed(clock=int(NOON.timestamp())))
    assert status == 200, doc
    return fx


def test_the_provisioners_whole_sequence_runs_unmodified(guested):
    gcs, tc = manager(guested.base_url), watcher(guested.base_url)
    upload = provision(gcs, tc, UPLOAD, "c-0001", WRITERS, "rw")
    read = provision(gcs, tc, READ, "c-0001", READERS, "r")
    # Idempotent the consumer's way: the second run finds the guest by
    # its base path and makes nothing.
    assert provision(gcs, tc, UPLOAD, "c-0001", WRITERS, "rw") == upload
    assert len(list(gcs.get_user_credential_list(storage_gateway=GATEWAY))) == 1

    guest = gcs.get_collection(upload).data
    assert (guest["collection_type"], guest["mapped_collection_id"], guest["identity_id"]) == (
        "guest", UPLOAD, CLIENT_ID,
    )
    rules = list(tc.endpoint_acl_list(read))
    assert [(r["principal_type"], r["principal"], r["permissions"]) for r in rules] == [
        ("identity", CLIENT_ID, "rw"), ("group", READERS, "r"),
    ]

    gcs.update_collection(upload, GuestCollectionDocument(display_name="Renamed"))
    assert gcs.get_collection(upload).data["display_name"] == "Renamed"
    gcs.delete_collection(read)
    with pytest.raises(GCSAPIError) as exc:
        gcs.get_collection(read)
    assert (exc.value.http_status, exc.value.code) == (404, "not_found")


def test_the_gate_and_the_poll_through_the_sdk(guested):
    gcs, tc = manager(guested.base_url), watcher(guested.base_url)
    upload = provision(gcs, tc, UPLOAD, "c-0001", WRITERS, "rw")
    read = provision(gcs, tc, READ, "c-0001", READERS, "r")

    status, inbound = attempt(guested, ALICE, LAPTOP, upload, ("/home/alice/a.dat", "/run1/a.dat"))
    assert status == 200, inbound
    assert attempt(guested, DAVE, LAPTOP, upload)[0] == 200  # a manager, via the subgroup
    status, outbound = attempt(guested, BOB, read, LAPTOP, ("/run1/r.csv", "/home/bob/r.csv"))
    assert status == 200, outbound
    assert attempt(guested, BOB, LAPTOP, read)[0] == 403  # a reader does not write
    assert attempt(guested, CAROL, LAPTOP, upload)[0] == 403
    assert attempt(guested, CAROL, read, LAPTOP)[0] == 403

    arrived = [
        dict(t)
        for t in tc.paginated.endpoint_manager_task_list(
            filter_endpoint=UPLOAD, filter_endpoint_use="destination", filter_status="SUCCEEDED"
        ).items()
    ]
    assert len(arrived) == 2
    task = next(t for t in arrived if t["task_id"] == inbound["task_id"])
    assert task["destination_endpoint_id"] == upload
    assert task["destination_host_endpoint_id"] == UPLOAD
    assert task["destination_mapped_collection_id"] == UPLOAD
    assert task["destination_host_path"] == "/c-0001/"
    (row,) = tc.paginated.endpoint_manager_task_successful_transfers(task["task_id"]).items()
    assert row["destination_path"] == "/run1/a.dat"

    left = [
        t["task_id"]
        for t in tc.paginated.endpoint_manager_task_list(
            filter_endpoint=READ, filter_endpoint_use="source", filter_status="SUCCEEDED"
        ).items()
    ]
    assert left == [outbound["task_id"]]
    assert list(
        tc.paginated.endpoint_manager_task_list(
            filter_endpoint=READ, filter_endpoint_use="destination", filter_status="SUCCEEDED"
        ).items()
    ) == []

    # Out of the group, out of the collection.
    groups = GroupsClient(authorizer=AccessTokenAuthorizer("t-platform"), base_url=guested.base_url)
    groups.batch_membership_action(WRITERS, BatchMembershipActions().remove_members([ALICE]))
    assert attempt(guested, ALICE, LAPTOP, upload)[0] == 403


def test_gcs_refusals_parse_as_gcs_errors(guested):
    gcs = manager(guested.base_url, CLOSED)
    with pytest.raises(GCSAPIError) as exc:
        gcs.create_collection(
            GuestCollectionDocument(
                display_name="nope", mapped_collection_id=CLOSED,
                user_credential_id="00000000-0000-4000-8000-000000000000",
                collection_base_path="/x/",
            )
        )
    assert (exc.value.http_status, exc.value.code) == (403, "permission_denied")
    assert "allow_guest_collections" in exc.value.message

    with pytest.raises(GCSAPIError) as exc:
        as_person(guested.base_url, "t-bob").create_collection(
            GuestCollectionDocument(
                display_name="mine", mapped_collection_id=UPLOAD,
                user_credential_id="00000000-0000-4000-8000-000000000000",
                collection_base_path="/bob/",
            )
        )
    assert (exc.value.http_status, exc.value.code) == (403, "permission_denied")
    assert "not mapped" in exc.value.message

    tc = watcher(guested.base_url)
    upload = provision(manager(guested.base_url), tc, UPLOAD, "c-0001", WRITERS, "rw")
    with pytest.raises(GCSAPIError) as exc:
        manager(guested.base_url).update_collection(
            upload, GuestCollectionDocument(collection_base_path="/c-0002/")
        )
    assert (exc.value.http_status, exc.value.code) == (400, "bad_request")


def test_permission_refusals_parse_as_transfer_errors(guested):
    gcs, tc = manager(guested.base_url), watcher(guested.base_url)
    upload = provision(gcs, tc, UPLOAD, "c-0001", WRITERS, "rw")
    rule = {"DATA_TYPE": "access", "principal_type": "group", "principal": WRITERS,
            "path": "/", "permissions": "rw"}
    with pytest.raises(TransferAPIError) as exc:
        tc.add_endpoint_acl_rule(upload, rule)
    assert (exc.value.http_status, exc.value.code) == (409, "Exists")

    role_rule = next(r for r in tc.endpoint_acl_list(upload) if r["role_id"])
    assert role_rule["id"] is None and role_rule["role_type"] == "administrator"
    with pytest.raises(TransferAPIError) as exc:
        tc.delete_endpoint_acl_rule(upload, role_rule["role_id"])
    assert (exc.value.http_status, exc.value.code) == (404, "AccessRuleNotFound")

    # Plant 998 more through the control plane (a thousand SDK round
    # trips would be most of this suite's wall time), then let the SDK
    # make the thousandth and be refused the thousand-and-first.
    _, state, _ = guested.get("/_fauxbus/state")
    state["guest_collections"][upload]["permissions"].update({
        f"00000000-0000-4000-8000-{0xa0000 + i:012x}": {
            "principal_type": "identity", "principal": f"00000000-0000-4000-8000-{0xb0000 + i:012x}",
            "path": "/", "permissions": "r", "create_time": 0,
        }
        for i in range(998)
    })
    assert guested.post("/_fauxbus/seed", state)[0] == 200
    tc.add_endpoint_acl_rule(upload, {**rule, "principal": READERS})
    with pytest.raises(TransferAPIError) as exc:
        tc.add_endpoint_acl_rule(upload, {**rule, "principal": BOB, "principal_type": "identity"})
    assert (exc.value.http_status, exc.value.code) == (409, "LimitExceeded")

    explicit = [r for r in tc.endpoint_acl_list(upload) if r["id"]]
    assert len(explicit) == 1000
    tc.delete_endpoint_acl_rule(upload, explicit[0]["id"])
