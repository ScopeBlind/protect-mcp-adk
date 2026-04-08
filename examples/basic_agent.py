"""
Basic Google ADK agent with Ed25519 receipt signing.

Every tool call produces a cryptographic receipt following the
IETF Internet-Draft format (draft-farley-acta-signed-receipts).

Usage:
    pip install protect-mcp-adk
    python basic_agent.py

Verify receipts:
    npx @veritasacta/verify@0.2.5 receipts.jsonl --key <public-key-hex>
"""

from google.adk import Agent
from google.adk.tools import FunctionTool

from protect_mcp_adk import ReceiptPlugin, ReceiptSigner


# Define tools
def search(query: str) -> dict:
    """Search the web for information."""
    return {"results": [f"Result for: {query}"], "count": 1}


def read_file(path: str) -> dict:
    """Read a file from the local filesystem."""
    return {"content": f"Contents of {path}", "size": 42}


def execute_command(command: str) -> dict:
    """Execute a shell command."""
    return {"stdout": f"Output of: {command}", "exit_code": 0}


# Initialize receipt signing
signer = ReceiptSigner.generate()
plugin = ReceiptPlugin(
    signer,
    auto_export_path="receipts.jsonl",
    log_receipts=True,
)

# Create agent with receipt plugin
agent = Agent(
    model="gemini-2.0-flash",
    name="research_agent",
    instruction="You are a helpful research assistant.",
    tools=[
        FunctionTool(search),
        FunctionTool(read_file),
        FunctionTool(execute_command),
    ],
    plugins=[plugin],
)

print(f"Agent initialized with receipt signing")
print(f"Public key: {signer.public_key_hex}")
print(f"Key ID: {signer.kid}")
print()
print(f"Verify receipts after execution:")
print(f"  {plugin.get_verification_command()}")
print()
print(f"To run: use google.adk.Runner or adk web")
