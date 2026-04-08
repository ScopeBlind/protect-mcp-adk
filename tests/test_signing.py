"""Tests for the receipt signing module."""

import json
import pytest
from src.signing import ReceiptSigner, Receipt, _jcs_canonicalize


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
