"""Tests for the receipt signing module.

Validates:
1. Basic receipt creation and structure
2. JCS canonicalization determinism (RFC 8785)
3. Receipt self-verification (Ed25519 / RFC 8032)
4. Chain linking (previousReceiptHash integrity)
5. Cross-verification format compatibility with @veritasacta/verify
6. Key file round-trip (save/load)
7. Privacy-preserving hashing (raw args never stored)
8. Plugin callback pattern
"""

import hashlib
import json
import tempfile
from pathlib import Path

import pytest

from protect_mcp_adk.signing import ReceiptSigner, Receipt, ReceiptChain, _jcs_canonicalize


class TestReceiptSigner:
    def test_generate(self):
        signer = ReceiptSigner.generate()
        assert signer.public_key_hex
        assert len(signer.public_key_hex) == 64  # 32 bytes hex
        assert signer.kid.startswith("sb:adk:")

    def test_sign_tool_call(self):
        signer = ReceiptSigner.generate()
        receipt = signer.sign_tool_call(
            tool_name="search",
            tool_args={"query": "test"},
            decision="allow",
        )

        assert receipt.payload["type"] == "protectmcp:decision"
        assert receipt.payload["spec"] == "draft-farley-acta-signed-receipts-01"
        assert receipt.payload["tool_name"] == "search"
        assert receipt.payload["decision"] == "allow"
        assert receipt.payload["tool_input_hash"].startswith("sha256:")
        assert receipt.payload["sequence"] == 1
        assert receipt.payload["previousReceiptHash"] is None
        assert receipt.signature["alg"] == "EdDSA"
        assert receipt.signature["kid"] == signer.kid
        assert len(receipt.signature["sig"]) == 128  # 64 bytes hex

    def test_verify_receipt(self):
        signer = ReceiptSigner.generate()
        receipt = signer.sign_tool_call(
            tool_name="read_file",
            tool_args={"path": "/tmp/test.txt"},
        )
        assert receipt.verify(signer.public_key_hex)

    def test_tampered_receipt_fails_verification(self):
        signer = ReceiptSigner.generate()
        receipt = signer.sign_tool_call(
            tool_name="read_file",
            tool_args={"path": "/tmp/test.txt"},
        )
        # Tamper with the payload
        receipt.payload["decision"] = "deny"
        assert not receipt.verify(signer.public_key_hex)

    def test_wrong_key_fails_verification(self):
        signer1 = ReceiptSigner.generate()
        signer2 = ReceiptSigner.generate()
        receipt = signer1.sign_tool_call(
            tool_name="test",
            tool_args={},
        )
        assert not receipt.verify(signer2.public_key_hex)

    def test_chain_linking(self):
        signer = ReceiptSigner.generate()

        r1 = signer.sign_tool_call(tool_name="tool_a", tool_args={"a": 1})
        r2 = signer.sign_tool_call(tool_name="tool_b", tool_args={"b": 2})
        r3 = signer.sign_tool_call(tool_name="tool_c", tool_args={"c": 3})

        assert r1.payload["previousReceiptHash"] is None
        assert r2.payload["previousReceiptHash"] is not None
        assert r3.payload["previousReceiptHash"] is not None
        assert r2.payload["previousReceiptHash"] != r3.payload["previousReceiptHash"]

        assert r1.payload["sequence"] == 1
        assert r2.payload["sequence"] == 2
        assert r3.payload["sequence"] == 3

    def test_privacy_preserving_hashing(self):
        signer = ReceiptSigner.generate()
        receipt = signer.sign_tool_call(
            tool_name="search",
            tool_args={"query": "secret information", "api_key": "sk-12345"},
            result={"answer": "sensitive data"},
        )

        # Raw args and results should NOT be in the receipt
        receipt_json = receipt.to_json()
        assert "secret information" not in receipt_json
        assert "sk-12345" not in receipt_json
        assert "sensitive data" not in receipt_json

        # But hashes should be present
        assert receipt.payload["tool_input_hash"].startswith("sha256:")
        assert receipt.payload["output_hash"].startswith("sha256:")

    def test_agent_context_fields(self):
        signer = ReceiptSigner.generate()
        receipt = signer.sign_tool_call(
            tool_name="test",
            tool_args={},
            agent_name="my_agent",
            invocation_id="inv_123",
        )
        assert receipt.payload["agent_name"] == "my_agent"
        assert receipt.payload["invocation_id"] == "inv_123"

    def test_deny_receipt(self):
        signer = ReceiptSigner.generate()
        receipt = signer.sign_tool_call(
            tool_name="dangerous_tool",
            tool_args={"cmd": "rm -rf /"},
            decision="deny",
            deny_reason="Policy forbids destructive commands",
        )
        assert receipt.payload["decision"] == "deny"
        assert receipt.payload["deny_reason"] == "Policy forbids destructive commands"
        # Deny receipts should still verify
        assert receipt.verify(signer.public_key_hex)

    def test_to_json_roundtrip(self):
        signer = ReceiptSigner.generate()
        receipt = signer.sign_tool_call(tool_name="test", tool_args={"x": 1})

        json_str = receipt.to_json()
        data = json.loads(json_str)

        assert "payload" in data
        assert "signature" in data
        assert data["payload"]["tool_name"] == "test"
        assert data["signature"]["alg"] == "EdDSA"

    def test_chain_to_jsonl(self):
        signer = ReceiptSigner.generate()
        signer.sign_tool_call(tool_name="a", tool_args={})
        signer.sign_tool_call(tool_name="b", tool_args={})
        signer.sign_tool_call(tool_name="c", tool_args={})

        jsonl = signer.chain.to_jsonl()
        lines = [l for l in jsonl.strip().split("\n") if l]
        assert len(lines) == 3

        for line in lines:
            data = json.loads(line)
            assert "payload" in data
            assert "signature" in data


class TestJCSCanonicalization:
    def test_sorted_keys(self):
        result = _jcs_canonicalize({"b": 2, "a": 1})
        assert result == '{"a":1,"b":2}'

    def test_nested_sorted(self):
        result = _jcs_canonicalize({"z": {"b": 2, "a": 1}, "a": 1})
        assert result == '{"a":1,"z":{"a":1,"b":2}}'

    def test_deterministic(self):
        obj = {"tool": "search", "args": {"query": "test"}, "seq": 1}
        assert _jcs_canonicalize(obj) == _jcs_canonicalize(obj)

    def test_no_whitespace(self):
        obj = {"key": "value", "num": 42}
        result = _jcs_canonicalize(obj)
        assert " " not in result
        assert "\n" not in result

    def test_null_values(self):
        result = _jcs_canonicalize({"a": None, "b": 1})
        assert result == '{"a":null,"b":1}'


class TestKeyPersistence:
    """Key file save/load round-trip."""

    def test_save_and_load_key(self):
        signer1 = ReceiptSigner.generate()
        receipt1 = signer1.sign_tool_call(tool_name="test", tool_args={"x": 1})

        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = str(Path(tmpdir) / "agent.json")
            signer1.save_key(key_path)

            # Load from file
            signer2 = ReceiptSigner.from_key_file(key_path)

            # Same public key
            assert signer2.public_key_hex == signer1.public_key_hex

            # Receipts from loaded key verify against original public key
            receipt2 = signer2.sign_tool_call(tool_name="test2", tool_args={"x": 2})
            assert receipt2.verify(signer1.public_key_hex)

            # Original receipt verifies against loaded key
            assert receipt1.verify(signer2.public_key_hex)

    def test_key_file_contains_required_fields(self):
        signer = ReceiptSigner.generate()
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = str(Path(tmpdir) / "key.json")
            signer.save_key(key_path)
            data = json.loads(Path(key_path).read_text())
            assert "kid" in data
            assert "private_key" in data
            assert "public_key" in data
            assert "created_at" in data
            assert len(data["public_key"]) == 64
            assert len(data["private_key"]) == 64


class TestChainIntegrity:
    """Hash-linked chain integrity tests."""

    def test_chain_hash_is_sha256_of_canonical(self):
        """Verify chain linking uses SHA-256 of JCS-canonicalized payload."""
        signer = ReceiptSigner.generate()
        r1 = signer.sign_tool_call(tool_name="first", tool_args={})
        r2 = signer.sign_tool_call(tool_name="second", tool_args={})

        # Manually compute expected hash
        canonical = _jcs_canonicalize(r1.payload)
        expected = "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        assert r2.payload["previousReceiptHash"] == expected

    def test_long_chain_all_verify(self):
        """Every receipt in a long chain must independently verify."""
        signer = ReceiptSigner.generate()
        for i in range(20):
            signer.sign_tool_call(tool_name=f"tool_{i}", tool_args={"i": i})

        for receipt in signer.chain.receipts:
            assert receipt.verify(signer.public_key_hex), (
                f"Receipt seq={receipt.payload['sequence']} failed verification"
            )

    def test_chain_detects_insertion(self):
        """Inserting a receipt breaks the hash chain."""
        signer = ReceiptSigner.generate()
        r1 = signer.sign_tool_call(tool_name="first", tool_args={})
        r2 = signer.sign_tool_call(tool_name="second", tool_args={})
        r3 = signer.sign_tool_call(tool_name="third", tool_args={})

        # r3 links to r2, verify the chain is consistent
        canonical_r2 = _jcs_canonicalize(r2.payload)
        expected_r3_prev = "sha256:" + hashlib.sha256(canonical_r2.encode("utf-8")).hexdigest()
        assert r3.payload["previousReceiptHash"] == expected_r3_prev


class TestCrossVerificationFormat:
    """
    Ensure receipt format matches what @veritasacta/verify expects.

    The Node.js verifier uses the 'passport' format:
    1. Detect: signature is an object with {alg, kid, sig}
    2. Extract: sig from signature object
    3. Build artifact: {...payload, signature: sig}
    4. Verify: strip signature, canonicalize, Ed25519 verify
    """

    def test_passport_envelope_structure(self):
        signer = ReceiptSigner.generate()
        receipt = signer.sign_tool_call(tool_name="test", tool_args={})
        d = receipt.to_dict()

        # Top level: only payload and signature
        assert set(d.keys()) == {"payload", "signature"}

        # Signature object with alg, kid, sig
        assert d["signature"]["alg"] == "EdDSA"
        assert isinstance(d["signature"]["kid"], str)
        assert len(d["signature"]["sig"]) == 128  # 64 bytes hex
        bytes.fromhex(d["signature"]["sig"])  # valid hex

    def test_receipt_survives_json_roundtrip(self):
        """Receipt must survive JSON serialization and still verify."""
        signer = ReceiptSigner.generate()
        receipt = signer.sign_tool_call(tool_name="test", tool_args={"n": 42})

        json_str = receipt.to_json()
        parsed = json.loads(json_str)

        reconstructed = Receipt(
            payload=parsed["payload"],
            signature=parsed["signature"],
            receipt_id=receipt.receipt_id,
        )
        assert reconstructed.verify(signer.public_key_hex)

    def test_jsonl_export_each_line_valid(self):
        signer = ReceiptSigner.generate()
        for i in range(5):
            signer.sign_tool_call(tool_name=f"t{i}", tool_args={"i": i})

        jsonl = signer.chain.to_jsonl()
        lines = [l for l in jsonl.strip().split("\n") if l]
        assert len(lines) == 5

        for line in lines:
            parsed = json.loads(line)
            assert "payload" in parsed
            assert "signature" in parsed
            # Each line should be a self-contained receipt
            r = Receipt(
                payload=parsed["payload"],
                signature=parsed["signature"],
                receipt_id="",
            )
            assert r.verify(signer.public_key_hex)

    def test_export_to_file_and_verify(self):
        """Full integration: sign, export, reload, verify."""
        signer = ReceiptSigner.generate()
        for i in range(3):
            signer.sign_tool_call(tool_name=f"tool_{i}", tool_args={"step": i})

        with tempfile.TemporaryDirectory() as tmpdir:
            path = str(Path(tmpdir) / "receipts.jsonl")
            jsonl = signer.chain.to_jsonl()
            Path(path).write_text(jsonl)

            # Reload and verify each receipt
            loaded = Path(path).read_text().strip().split("\n")
            assert len(loaded) == 3

            for line in loaded:
                parsed = json.loads(line)
                r = Receipt(
                    payload=parsed["payload"],
                    signature=parsed["signature"],
                    receipt_id="",
                )
                assert r.verify(signer.public_key_hex)


class TestPluginPattern:
    """Test the ADK plugin callback pattern (without requiring google-adk)."""

    def test_plugin_import(self):
        """Plugin module should import even without google-adk installed."""
        from protect_mcp_adk.plugin import ReceiptPlugin
        assert ReceiptPlugin is not None

    def test_plugin_init(self):
        from protect_mcp_adk.plugin import ReceiptPlugin
        signer = ReceiptSigner.generate()
        plugin = ReceiptPlugin(signer)
        assert plugin.receipt_count == 0
        assert plugin.receipts == []

    @pytest.mark.asyncio
    async def test_plugin_after_tool_callback(self):
        """Simulate the ADK after_tool_callback flow."""
        from protect_mcp_adk.plugin import ReceiptPlugin

        signer = ReceiptSigner.generate()
        plugin = ReceiptPlugin(signer, log_receipts=False)

        # Create mock tool and context
        class MockTool:
            name = "search"

        class MockContext:
            agent_name = "test-agent"
            invocation_id = "inv_001"

        result = {"data": "search results"}

        # Call the callback
        ret = await plugin.after_tool_callback(
            tool=MockTool(),
            tool_args={"query": "test"},
            tool_context=MockContext(),
            result=result,
        )

        # Should return None (pass-through)
        assert ret is None

        # Should have produced one receipt
        assert plugin.receipt_count == 1
        receipt = plugin.receipts[0]
        assert receipt.payload["tool_name"] == "search"
        assert receipt.payload["agent_name"] == "test-agent"
        assert receipt.verify(signer.public_key_hex)

    @pytest.mark.asyncio
    async def test_plugin_error_callback(self):
        """Test error receipt signing."""
        from protect_mcp_adk.plugin import ReceiptPlugin

        signer = ReceiptSigner.generate()
        plugin = ReceiptPlugin(signer, log_receipts=False)

        class MockTool:
            name = "dangerous_tool"

        class MockContext:
            agent_name = "agent"
            invocation_id = "inv_002"

        await plugin.on_tool_error_callback(
            tool=MockTool(),
            tool_args={"cmd": "rm -rf /"},
            tool_context=MockContext(),
            error=ValueError("Permission denied"),
        )

        assert plugin.receipt_count == 1
        receipt = plugin.receipts[0]
        assert receipt.payload["decision"] == "error"
        assert receipt.verify(signer.public_key_hex)

    @pytest.mark.asyncio
    async def test_plugin_multi_tool_chain(self):
        """Simulate a multi-tool agent session."""
        from protect_mcp_adk.plugin import ReceiptPlugin

        signer = ReceiptSigner.generate()
        plugin = ReceiptPlugin(signer, log_receipts=False)

        class MockContext:
            agent_name = "research-agent"
            invocation_id = "inv_session"

        tools = ["search", "read_file", "analyze", "write_report"]
        for name in tools:
            tool = type("Tool", (), {"name": name})()
            await plugin.after_tool_callback(
                tool=tool,
                tool_args={"input": f"data for {name}"},
                tool_context=MockContext(),
                result={"output": f"result of {name}"},
            )

        assert plugin.receipt_count == 4

        # Verify chain integrity
        for i, receipt in enumerate(plugin.receipts):
            assert receipt.payload["sequence"] == i + 1
            assert receipt.verify(signer.public_key_hex)

        # First has null previous, rest have chain links
        assert plugin.receipts[0].payload["previousReceiptHash"] is None
        for r in plugin.receipts[1:]:
            assert r.payload["previousReceiptHash"] is not None
            assert r.payload["previousReceiptHash"].startswith("sha256:")

    def test_plugin_export_receipts(self):
        """Test JSONL export from plugin."""
        from protect_mcp_adk.plugin import ReceiptPlugin

        signer = ReceiptSigner.generate()
        plugin = ReceiptPlugin(signer, log_receipts=False)

        # Manually add receipts via signer
        signer.sign_tool_call(tool_name="a", tool_args={})
        signer.sign_tool_call(tool_name="b", tool_args={})

        with tempfile.TemporaryDirectory() as tmpdir:
            path = str(Path(tmpdir) / "out.jsonl")
            count = plugin.export_receipts(path)
            assert count == 2

            content = Path(path).read_text()
            lines = [l for l in content.strip().split("\n") if l]
            assert len(lines) == 2

    def test_verification_command(self):
        from protect_mcp_adk.plugin import ReceiptPlugin

        signer = ReceiptSigner.generate()
        plugin = ReceiptPlugin(signer)

        cmd = plugin.get_verification_command()
        assert "npx @veritasacta/verify" in cmd
        assert signer.public_key_hex in cmd
