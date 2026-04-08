"""
Google ADK Plugin for Ed25519 receipt signing.

Every tool call produces a cryptographic receipt following the
IETF Internet-Draft format (draft-farley-acta-signed-receipts).
Receipts are independently verifiable offline:

    npx @veritasacta/verify@0.2.5 receipts.jsonl --key <public-key-hex>

Usage:
    from google.adk import Agent
    from protect_mcp_adk import ReceiptPlugin, ReceiptSigner

    signer = ReceiptSigner.generate()
    plugin = ReceiptPlugin(signer)

    agent = Agent(
        model="gemini-2.0-flash",
        tools=[search_tool, database_tool],
        plugins=[plugin],
    )

    # After execution:
    print(f"{plugin.receipt_count} receipts signed")
    plugin.export_receipts("receipts.jsonl")
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any, Optional

from .signing import Receipt, ReceiptSigner

logger = logging.getLogger(__name__)

try:
    from google.adk.plugins.base_plugin import BasePlugin
    from google.adk.tools.base_tool import BaseTool
    from google.adk.agents.context import Context

    _ADK_AVAILABLE = True
except ImportError:
    _ADK_AVAILABLE = False

    # Stub classes for when ADK is not installed (allows import for testing)
    class BasePlugin:  # type: ignore[no-redef]
        pass

    class BaseTool:  # type: ignore[no-redef]
        name: str = ""

    class Context:  # type: ignore[no-redef]
        agent_name: str = ""
        invocation_id: str = ""


class ReceiptPlugin(BasePlugin):
    """ADK plugin that signs every tool call with Ed25519.

    Hooks into after_tool_callback to produce a receipt for each
    tool execution. Receipts follow the IETF draft-farley-acta-signed-receipts
    envelope format and are independently verifiable offline.

    Attributes:
        signer: The ReceiptSigner instance for cryptographic operations.
        receipts: List of all receipts produced during this session.
        receipt_count: Number of receipts produced.
        auto_export_path: Optional path to auto-export receipts as JSONL.
    """

    def __init__(
        self,
        signer: ReceiptSigner,
        auto_export_path: Optional[str] = None,
        log_receipts: bool = True,
    ):
        if _ADK_AVAILABLE:
            super().__init__()
        self.signer = signer
        self.auto_export_path = auto_export_path
        self.log_receipts = log_receipts

    @property
    def receipts(self) -> list[Receipt]:
        return self.signer.chain.receipts

    @property
    def receipt_count(self) -> int:
        return self.signer.chain.length

    async def after_tool_callback(
        self,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: Context,
        result: dict[str, Any],
    ) -> Optional[dict[str, Any]]:
        """Sign a receipt after each tool execution.

        The receipt captures:
        - Tool name and input hash (privacy-preserving)
        - Output hash (privacy-preserving)
        - Agent name and invocation ID (from ADK context)
        - Ed25519 signature over JCS-canonicalized payload
        - Chain link to previous receipt (tamper-evident ordering)

        Returns the original result unchanged. The receipt is stored
        in the signer's chain and optionally auto-exported.
        """
        try:
            agent_name = getattr(tool_context, "agent_name", None)
            invocation_id = getattr(tool_context, "invocation_id", None)

            receipt = self.signer.sign_tool_call(
                tool_name=tool.name,
                tool_args=tool_args,
                decision="allow",
                result=result,
                agent_name=agent_name,
                invocation_id=str(invocation_id) if invocation_id else None,
            )

            if self.log_receipts:
                logger.info(
                    "Receipt signed: %s tool=%s seq=%d",
                    receipt.receipt_id[:24],
                    tool.name,
                    receipt.payload.get("sequence", 0),
                )

            # Auto-export if configured
            if self.auto_export_path:
                self._append_receipt(receipt)

        except Exception as e:
            # Never block tool execution due to signing failure
            logger.warning("Receipt signing failed for tool %s: %s", tool.name, e)

        # Return None to pass through the original result unchanged
        return None

    async def before_tool_callback(
        self,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: Context,
    ) -> Optional[dict[str, Any]]:
        """Optional: sign a pre-execution receipt for policy evaluation.

        Override this method to add Cedar policy evaluation before
        tool execution. Return a dict to block the tool call with
        a deny receipt.
        """
        # Default: allow all tools (no policy evaluation)
        return None

    async def on_tool_error_callback(
        self,
        tool: BaseTool,
        tool_args: dict[str, Any],
        tool_context: Context,
        error: Exception,
    ) -> Optional[dict[str, Any]]:
        """Sign a receipt for tool execution errors."""
        try:
            self.signer.sign_tool_call(
                tool_name=tool.name,
                tool_args=tool_args,
                decision="error",
                agent_name=getattr(tool_context, "agent_name", None),
                deny_reason=str(error),
            )
        except Exception as e:
            logger.warning("Error receipt signing failed: %s", e)
        return None

    def export_receipts(self, path: str) -> int:
        """Export all receipts as JSONL file.

        Returns the number of receipts exported.
        """
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(self.signer.chain.to_jsonl())
        return self.receipt_count

    def _append_receipt(self, receipt: Receipt) -> None:
        """Append a single receipt to the auto-export file."""
        p = Path(self.auto_export_path)  # type: ignore
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "a") as f:
            f.write(receipt.to_json(indent=None) + "\n")

    def get_verification_command(self) -> str:
        """Return the command to verify this session's receipts."""
        return (
            f"npx @veritasacta/verify@0.2.5 receipts.jsonl "
            f"--key {self.signer.public_key_hex}"
        )
