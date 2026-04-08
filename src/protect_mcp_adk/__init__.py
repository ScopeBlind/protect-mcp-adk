"""protect-mcp-adk: Ed25519 receipt signing for Google ADK agents."""

from .plugin import ReceiptPlugin
from .signing import ReceiptSigner, Receipt

__all__ = ["ReceiptPlugin", "ReceiptSigner", "Receipt"]
__version__ = "0.1.0"
