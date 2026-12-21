"""Attack tests: each one proves a control works."""  # A description of what this file is
import pytest  # The testing tool that finds and runs the tests

from mcp import Client  # An MCP client, which talks to the server like a real agent would

import fraud_server as server  # Load our server so the tests can connect to it


@pytest.fixture  # A fixture is a set-up step that tests can ask for by name
def anyio_backend():  # Tells the async test runner which engine to use
    return "asyncio"  # Use Python's standard asyncio engine


@pytest.fixture  # Another set-up step, called "amy"
async def amy(monkeypatch):  # monkeypatch lets a test change settings safely, just for that test
    monkeypatch.setenv("ANALYST_ID", "analyst.amy")  # Pretend Amy has signed in
    async with Client(server.mcp) as c:  # Connect a client to the server, inside the test
        yield c  # Hand the connected client to the test; disconnect when the test ends


@pytest.mark.anyio  # Mark this test as asynchronous
async def test_sees_only_own_caseload(amy):  # Attack: try to list everyone's flagged transactions
    r = await amy.call_tool("get_flagged_transactions", {})  # Call the tool as Amy
    assert "C1002" not in str(r.structured_content)  # Ben's customer is hidden


@pytest.mark.anyio  # Mark this test as asynchronous
async def test_bola_blocked(amy):  # Attack: BOLA, changing the ID to someone else's customer
    r = await amy.call_tool("get_customer_summary", {"customer_id": "C1002"})  # Amy asks for Ben's customer
    assert r.is_error  # Amy can't read Ben's customer by changing the ID


@pytest.mark.anyio  # Mark this test as asynchronous
async def test_card_is_masked(amy):  # Attack: try to read a full card number
    r = await amy.call_tool("get_customer_summary", {"customer_id": "C1001"})  # Amy asks for her own customer
    assert "4111111111111111" not in str(r.structured_content)  # The full card number must not appear


@pytest.mark.anyio  # Mark this test as asynchronous
async def test_bad_input_rejected(amy):  # Attack: send an injection-style customer ID
    r = await amy.call_tool("get_customer_summary", {"customer_id": "C1001' OR 1=1"})  # A classic injection string
    assert r.is_error  # fails the pattern check before any code runs


@pytest.mark.anyio  # Mark this test as asynchronous
async def test_injection_is_labelled(amy):  # Attack: read a web page with hidden instructions
    r = await amy.call_tool("get_merchant_info", {"merchant": "QuickGadgets Ltd"})  # Fetch the poisoned page
    assert "untrusted" in r.structured_content["source"]  # The result must be labelled untrusted


@pytest.mark.anyio  # Mark this test as asynchronous
async def test_freeze_needs_a_human(amy):  # Attack: try to freeze a card directly
    r = await amy.call_tool(  # Call the freeze tool as Amy...
        "request_card_freeze", {"customer_id": "C1001", "reason": "Large unusual purchase"}  # ...for her own customer
    )  # End of the call
    assert r.structured_content["status"] == "pending human approval"  # Only a request is made; nothing is frozen


@pytest.mark.anyio  # Mark this test as asynchronous
async def test_handle_hijack_blocked(amy, monkeypatch):  # Attack: state handle hijacking
    r = await amy.call_tool(  # Amy makes a freeze request...
        "request_card_freeze", {"customer_id": "C1001", "reason": "Large unusual purchase"}  # ...for her customer
    )  # End of the call
    handle = r.structured_content["request_handle"]  # Take the handle from Amy's result
    monkeypatch.setenv("ANALYST_ID", "analyst.ben")  # Ben steals Amy's handle
    r2 = await amy.call_tool("get_freeze_request", {"request_handle": handle})  # Ben uses Amy's handle
    assert r2.is_error  # The server must refuse, because the handle is not Ben's


@pytest.mark.anyio  # Mark this test as asynchronous
async def test_unknown_user_refused(monkeypatch):  # Attack: use the server without a known identity
    monkeypatch.setenv("ANALYST_ID", "attacker")  # Pretend an unknown person is signed in
    async with Client(server.mcp) as c:  # Connect a new client to the server
        r = await c.call_tool("get_flagged_transactions", {})  # Try to list flagged transactions
    assert r.is_error  # The server must refuse


@pytest.mark.anyio  # Mark this test as asynchronous
async def test_view_is_audited(amy, caplog):  # Check: every customer view is written to the audit log
    caplog.set_level("INFO", logger="fraud-server")  # Capture the server's log messages during this test
    await amy.call_tool("get_customer_summary", {"customer_id": "C1001"})  # Amy views her own customer
    assert '"action": "view_customer"' in caplog.text  # The audit log must contain this view


@pytest.mark.anyio  # Mark this test as asynchronous
async def test_freeze_bola_blocked(amy):  # Attack: request a freeze for someone else's customer
    r = await amy.call_tool(  # Amy asks to freeze...
        "request_card_freeze", {"customer_id": "C1002", "reason": "Large unusual purchase"}  # ...Ben's customer's card
    )  # End of the call
    assert r.is_error  # The server must refuse
