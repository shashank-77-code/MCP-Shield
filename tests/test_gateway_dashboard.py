from __future__ import annotations

import asyncio
import json

from app.gateway_audit import GatewayAuditEvent, GatewayEventType, gateway_audit
from app.main import gateway_events


def test_gateway_dashboard_returns_one_json_safe_snapshot() -> None:
    async def exercise() -> None:
        await gateway_audit.clear()
        await gateway_audit.append(GatewayAuditEvent(
            event_type=GatewayEventType.REQUEST_RECEIVED,
            request_id="dashboard-regression",
            server_id="filesystem",
            tool_name="read_text_file",
        ))
        payload = (await gateway_events()).model_dump(mode="json")

        # This is the exact payload type consumed by response.json() in the dashboard.
        assert json.loads(json.dumps(payload)) == payload
        assert payload["events"]
        assert payload["metrics"]["tool_calls_total"] == 1
        assert payload["metrics"]["audit_event_count"] == len(payload["events"])
        assert payload["diagnostics"]["audit_store_id"] == gateway_audit.instance_id

    asyncio.run(exercise())
