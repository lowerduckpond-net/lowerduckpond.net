"""Keep disposable browser continuity distinct from restored-host response proof."""

from __future__ import annotations

import asyncio
import os
from collections.abc import Callable
from dataclasses import dataclass
from hashlib import sha256
from http import HTTPStatus
from uuid import uuid4

from playwright.async_api import Browser, Page

from scripts.m3_12_contracts import Document, digest, require
from scripts.m3_12_disposable_routing import (
    RESTORE_PHASES,
    PreparedRouting,
    RoutingEndpoint,
    require_prepared_cutover,
    reviewed_routing_policy,
)
from scripts.m3_12_droplet_edge import EDGE_PHASES
from scripts.m3_12_droplet_native import require_endpoint
from scripts.m3_12_droplet_observe import BROWSER_QUERY
from scripts.m3_12_droplet_scope import PAIRED_ALLOCATION
from scripts.m3_12_droplet_ssh import ReadExecutor, observe_browser_request

CONTINUITY_SLOT = "ldp-m3-12-local-continuity"


@dataclass(frozen=True)
class Continuity:
    """A marker from the original Page/context, with no server authority."""

    page: Page
    origin: str
    routing_sha256: str
    marker: str


async def remember_browser(
    page: Page, source: PreparedRouting, tenant_id: str, *, tenant_slug: str | None = None
) -> Continuity:
    origin = source.policy.expected_origin(tenant_id, slug=tenant_slug)
    require(source.role == "source" and page.url == origin + "/", "droplet-browser-origin-changed")
    marker = uuid4().hex
    await page.evaluate(
        "([slot, marker]) => localStorage.setItem(slot, marker)", [CONTINUITY_SLOT, marker]
    )
    return Continuity(page, origin, source.policy.sha256, marker)


async def browser_continuity(
    before: Continuity,
    destination_host: RoutingEndpoint,
    tenant_id: str,
    *,
    cutover: Document,
    tenant_slug: str | None = None,
) -> Document:
    """Revisit in the original context without attributing its state to the server."""
    destination = destination_host.prepared
    require_prepared_cutover(destination_host.inputs, destination, cutover)
    require(
        destination.role == "restore"
        and destination.policy.sha256 == before.routing_sha256
        and destination.policy.expected_origin(tenant_id, slug=tenant_slug) == before.origin
        and before.page.url == before.origin + "/",
        "droplet-browser-origin-changed",
    )
    await before.page.goto(before.origin + "/", wait_until="domcontentloaded", timeout=0)
    require(before.page.url == before.origin + "/", "droplet-browser-origin-changed")
    marker = await before.page.evaluate("(slot) => localStorage.getItem(slot)", CONTINUITY_SLOT)
    return {"origin": before.origin, "sameBrowserContinuity": marker == before.marker}


async def fresh_restored_response(  # noqa: PLR0913 - live proof inputs are independently scoped
    browser: Browser,
    destination_host: RoutingEndpoint,
    tenant_id: str,
    *,
    cutover: Document,
    expected_body_sha256: str,
    execute: ReadExecutor,
    retain: Callable[[Document], None] | None = None,
    tenant_slug: str | None = None,
) -> Document:
    """Require a fresh TLS visit and a separate restore-host observation of that request."""
    destination = destination_host.prepared
    inputs = destination_host.inputs
    require_prepared_cutover(inputs, destination, cutover)
    scope, intent = inputs.open(RESTORE_PHASES)
    require(
        scope["format"] != PAIRED_ALLOCATION or retain is not None,
        "paired-browser-original-required",
    )
    return {
        **await _fresh_response(
            browser,
            destination_host,
            tenant_id,
            scope,
            intent,
            expected_body_sha256=expected_body_sha256,
            execute=execute,
            retain=retain,
            tenant_slug=tenant_slug,
        ),
        "cutoverSha256": digest(cutover),
    }


async def fresh_source_response(  # noqa: PLR0913 - same browser and native readback as restore
    browser: Browser,
    source_host: RoutingEndpoint,
    tenant_id: str,
    *,
    policy_raw: bytes,
    expected_body_sha256: str,
    execute: ReadExecutor,
    retain: Callable[[Document], None],
    tenant_slug: str | None = None,
) -> Document:
    """Pin the same tenant response on the Source before the native fence."""
    scope, intent = source_host.inputs.open(EDGE_PHASES)
    fence_intent = source_host.inputs.attempt.directory / "journey-backup-fence-intent.json"
    require(
        scope["format"] == PAIRED_ALLOCATION
        and source_host.prepared.role == "source"
        and source_host.prepared.target_sha256 == intent["targets"]["source"]
        and source_host.prepared.policy == reviewed_routing_policy(scope, policy_raw),
        "paired-browser-source-changed",
    )
    require(not os.path.lexists(fence_intent), "paired-browser-source-fence-started")
    response = await _fresh_response(
        browser,
        source_host,
        tenant_id,
        scope,
        intent,
        expected_body_sha256=expected_body_sha256,
        execute=execute,
        retain=retain,
        tenant_slug=tenant_slug,
    )
    require(not os.path.lexists(fence_intent), "paired-browser-source-fence-started")
    return response


async def _fresh_response(  # noqa: PLR0913 - pinned browser and native observation inputs
    browser: Browser,
    endpoint: RoutingEndpoint,
    tenant_id: str,
    scope: Document,
    intent: Document,
    *,
    expected_body_sha256: str,
    execute: ReadExecutor,
    retain: Callable[[Document], None] | None,
    tenant_slug: str | None,
) -> Document:
    prepared = endpoint.prepared
    enrolled = require_endpoint(endpoint.endpoint, scope, intent)["enrollment"]
    origin = prepared.policy.expected_origin(tenant_id, slug=tenant_slug)
    role = "source" if prepared.role == "source" else "restored"
    request = uuid4().hex
    url = f"{origin}/?{BROWSER_QUERY}={request}"
    context = await browser.new_context(
        service_workers="block",
        ignore_https_errors=False,
        extra_http_headers={"Cache-Control": "no-cache"},
    )
    try:
        page = await context.new_page()
        response = await page.goto(url, wait_until="domcontentloaded", timeout=0)
        require(
            response is not None
            and response.status == HTTPStatus.OK
            and response.url == page.url == url,
            f"droplet-browser-{role}-response-missing",
        )
        assert response is not None  # noqa: S101 - checked above
        body = sha256(await response.body()).hexdigest()
        require(body == expected_body_sha256, f"droplet-browser-{role}-body-changed")
        observed = await asyncio.to_thread(
            observe_browser_request,
            endpoint.endpoint,
            origin.removeprefix("https://"),
            request,
            executor=execute,
        )
        guest = observed["observation"]
        require(
            observed["origin"] == origin
            and observed["requestId"] == request
            and guest["bootSha256"] == prepared.boot_sha256
            and guest["state"]
            == {
                "artifactSha256": scope["candidate"]["hostAgentSha256"],
                "launchPresent": True,
                "publication": "enabled",
            }
            and guest["hostIdentity"]
            == {
                key: enrolled[key] for key in ("machineSha256", "systemUuidSha256", "hostKeySha256")
            },
            f"droplet-browser-{role}-host-unproven",
        )
        if retain is not None:
            retain(observed)
        return {
            "routingSha256": prepared.policy.sha256,
            "bodySha256": body,
            "nativeRequestSha256": digest(observed),
        }
    finally:
        await context.close()
