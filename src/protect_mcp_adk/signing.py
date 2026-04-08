"""
Ed25519 receipt signing following draft-farley-acta-signed-receipts.

Produces Passport-envelope receipts: { payload: {...}, signature: {alg, kid, sig} }
Canonicalization: JCS (RFC 8785) - deterministic sorted-key JSON.
Verification: npx @veritasacta/verify@0.2.5 receipt.json --key <public-key-hex>
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from nacl.signing import SigningKey, VerifyKey


@dataclass
class Receipt:
    """An Ed25519-signed receipt in IETF draft envelope format."""

    payload: dict[str, Any]
    signature: dict[str, str]
    receipt_id: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "payload": self.payload,
            "signature": self.signature,
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def verify(self, public_key_hex: str) -> bool:
        """Verify this receipt's signature against a public key.

        Compatible with @veritasacta/verify: signs the raw JCS-canonicalized
        bytes (Ed25519 handles internal hashing per RFC 8032).
        """
        try:
            verify_key = VerifyKey(bytes.fromhex(public_key_hex))
            canonical = _jcs_canonicalize(self.payload)
            message = canonical.encode("utf-8")
            sig_bytes = bytes.fromhex(self.signature["sig"])
            verify_key.verify(message, sig_bytes)
            return True
        except Exception:
            return False


@dataclass
class ReceiptChain:
    """Append-only chain of receipts with hash linking."""

    receipts: list[Receipt] = field(default_factory=list)
    _sequence: int = 0

    @property
    def length(self) -> int:
        return len(self.receipts)

    @property
    def last_hash(self) -> Optional[str]:
        if not self.receipts:
            return None
        canonical = _jcs_canonicalize(self.receipts[-1].payload)
        return "sha256:" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def append(self, receipt: Receipt) -> None:
        self.receipts.append(receipt)
        self._sequence += 1

    def to_jsonl(self) -> str:
        return "\n".join(r.to_json(indent=None) for r in self.receipts) + "\n"


class ReceiptSigner:
    """Signs receipts using Ed25519 following the IETF draft format.

    Usage:
        signer = ReceiptSigner.generate()
        # or
        signer = ReceiptSigner.from_key_file("keys/agent.json")

        receipt = signer.sign_tool_call(
            tool_name="search",
            tool_args={"query": "NVDA earnings"},
            decision="allow",
        )
    """

    def __init__(self, signing_key: SigningKey, kid: str, issuer: str = "protect-mcp-adk"):
        self._signing_key = signing_key
        self._kid = kid
        self._issuer = issuer
        self._session_id = f"sess_{os.urandom(6).hex()}"
        self._chain = ReceiptChain()

    @classmethod
    def generate(cls, issuer: str = "protect-mcp-adk") -> ReceiptSigner:
        """Generate a new Ed25519 keypair."""
        key = SigningKey.generate()
        pub_hex = key.verify_key.encode().hex()
        kid = f"sb:adk:{pub_hex[:12]}"
        return cls(key, kid, issuer)

    @classmethod
    def from_key_file(cls, path: str, issuer: str = "protect-mcp-adk") -> ReceiptSigner:
        """Load from a JSON key file (same format as protect-mcp)."""
        data = json.loads(Path(path).read_text())
        key = SigningKey(bytes.fromhex(data["private_key"]))
        return cls(key, data.get("kid", f"sb:adk:{data['public_key'][:12]}"), issuer)

    @property
    def public_key_hex(self) -> str:
        return self._signing_key.verify_key.encode().hex()

    @property
    def kid(self) -> str:
        return self._kid

    @property
    def chain(self) -> ReceiptChain:
        return self._chain

    def save_key(self, path: str) -> None:
        """Save the keypair to a JSON file."""
        data = {
            "kid": self._kid,
            "private_key": self._signing_key.encode().hex(),
            "public_key": self.public_key_hex,
            "created_at": datetime.now(timezone.utc).isoformat(),
        }
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(data, indent=2))

    def sign_tool_call(
        self,
        tool_name: str,
        tool_args: dict[str, Any],
        decision: str = "allow",
        result: Optional[dict[str, Any]] = None,
        agent_name: Optional[str] = None,
        invocation_id: Optional[str] = None,
        deny_reason: Optional[str] = None,
    ) -> Receipt:
        """Sign a tool call and produce a receipt in IETF draft format."""
        # Hash tool args (privacy-preserving: don't store raw args)
        args_str = json.dumps(tool_args, sort_keys=True, separators=(",", ":"))
        tool_input_hash = "sha256:" + hashlib.sha256(args_str.encode("utf-8")).hexdigest()

        # Hash result if provided
        result_hash = None
        if result is not None:
            result_str = json.dumps(result, sort_keys=True, separators=(",", ":"))
            result_hash = "sha256:" + hashlib.sha256(result_str.encode("utf-8")).hexdigest()

        self._chain._sequence += 1

        payload: dict[str, Any] = {
            "type": "protectmcp:decision",
            "spec": "draft-farley-acta-signed-receipts-01",
            "tool_name": tool_name,
            "tool_input_hash": tool_input_hash,
            "decision": decision,
            "issued_at": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
            "issuer_id": self._issuer,
            "session_id": self._session_id,
            "sequence": self._chain._sequence,
            "previousReceiptHash": self._chain.last_hash,
        }

        if deny_reason:
            payload["deny_reason"] = deny_reason
        if result_hash:
            payload["output_hash"] = result_hash
        if agent_name:
            payload["agent_name"] = agent_name
        if invocation_id:
            payload["invocation_id"] = invocation_id

        # Sign: JCS canonicalize -> Ed25519 (RFC 8032 handles internal hashing)
        # Compatible with @veritasacta/verify which signs raw canonical bytes
        canonical = _jcs_canonicalize(payload)
        message = canonical.encode("utf-8")
        sig = self._signing_key.sign(message).signature

        receipt_id = "sha256:" + hashlib.sha256(message).hexdigest()

        receipt = Receipt(
            payload=payload,
            signature={
                "alg": "EdDSA",
                "kid": self._kid,
                "sig": sig.hex(),
            },
            receipt_id=receipt_id,
        )

        self._chain.append(receipt)
        return receipt


def _jcs_canonicalize(obj: Any) -> str:
    """JCS (RFC 8785) canonicalization: sorted keys, no whitespace, deterministic."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
