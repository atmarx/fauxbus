"""Fauxbus — a wire-level fake of the Globus API.

Point real globus-sdk client code at a Fauxbus server and it runs
unmodified: same paths, same response shapes, same status codes — plus
deterministic failure on demand via the /_fauxbus/ control plane.
"""

# THE version.  pyproject.toml reads this literal at build time
# ([tool.hatch.version]), so bumping this one line is the whole bump —
# there is no second copy to keep in sync.  It is also what the server
# reports on the wire, which is why it has to be right: a consumer
# debugging a conformance mismatch asks GET /_fauxbus/ what it is
# talking to, and a stale answer sends them looking in the wrong place.
__version__ = "0.7.0.dev0"

# The globus-sdk version Fauxbus is held to: the conformance suite runs
# the real client at exactly this version.  Response shapes marked
# "recorded" come from fixtures shipped inside the SDK
# (globus_sdk/testing/data/), and each citation names the release it was
# read from.  4.8.1 from v0.1 until 2026-12-12.  4.11.0 since then, the
# release that first recorded the batch membership response.  Bumping is
# deliberate (see pyproject's conformance extra).  Diff testing/data/
# between the two releases first, because a new fixture can be a new
# obligation.
SDK_PIN = "4.11.0"

# What Fauxbus imitates, said once.  Three places tell a person what
# this build covers: `GET /_fauxbus/` on the wire, `fauxbus version` on
# the command line, and the banner `fauxbus serve` prints at boot.  They
# used to be three hand-written sentences.  The command line's stopped
# being edited after 0.4.0, so 0.5.0 shipped native apps, refresh tokens
# and identities lookup while `fauxbus version` still described a
# release without them.  0.6.0 joined the first two here and said "two
# places" in this very comment; the banner was the third, and it went
# out that day missing `refresh_token`.  Same shape as the
# version-number bug above: copies of one claim, and no test comparing
# them.  All three now read this tuple, so adding a surface here is the
# whole edit — and if you find a fourth, it belongs here too.
IMITATES = (
    "groups v2",
    "auth v2 (client_credentials, authorization_code + OIDC, refresh_token)",
    "transfer v0.10 (endpoint_manager task monitoring, guest-collection permissions)",
    "gcs manager api (guest collections, user credentials) at /gcs/<endpoint id>/api/",
)

# This URL ships inside every 501 body ("File an issue: ..."), which
# makes it principle 2's escape hatch: a loud 501 is only useful if the
# person reading it can act on it.  It pointed at the private Gitea
# through v0.1.1, so every stranger who hit an unimplemented endpoint
# was handed a link they couldn't open.  Public tracker or it's a dead
# end dressed up as an invitation.
ISSUES_URL = "https://github.com/atmarx/fauxbus/issues"
