import hashlib
import json
import time
from datetime import datetime, timezone

GENESIS_HASH = (
    "0000000000000000000000000000000000000000000000000000000000000000"
)


def _compute_hash(block: dict) -> str:
    """Return the SHA-256 hex-digest of the block (excluding its own 'hash' key)."""
    block_copy = {k: v for k, v in block.items() if k != "hash"}
    block_string = json.dumps(block_copy, sort_keys=True, default=str)
    return hashlib.sha256(block_string.encode("utf-8")).hexdigest()


def create_genesis_block() -> dict:
    """
    Create the immutable genesis block (index 0).
    Its previous_hash is set to the well-known GENESIS_HASH constant so every
    chain starts from the same cryptographic anchor.
    """
    block = {
        "index": 0,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "log_data": {
            "event": "GENESIS_BLOCK",
            "message": "Tamper-Evident Log Chain Initialised",
        },
        "previous_hash": GENESIS_HASH,
        "nonce": 0,
    }
    block["hash"] = _compute_hash(block)
    return block


def create_block(index: int, log_data: dict, previous_hash: str) -> dict:
   
    block = {
        "index": index,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "log_data": log_data,
        "previous_hash": previous_hash,
        "nonce": index,          # simple nonce 
    }
    block["hash"] = _compute_hash(block)
    return block



def verify_chain(chain: list) -> dict:
    """
    Walk the entire chain and return a detailed integrity report.

    Returns
    -------
    {
        "valid"          : bool,
        "total_blocks"   : int,
        "tampered_blocks": [list of block indices with issues],
        "violations"     : [list of human-readable error strings],
        "checked_at"     : ISO-8601 timestamp
    }
    """
    tampered = []
    violations = []

    for i, block in enumerate(chain):
        # --- 1. Recompute hash and compare ---
        expected_hash = _compute_hash(block)
        if block.get("hash") != expected_hash:
            tampered.append(block["index"])
            violations.append(
                f"Block #{block['index']} — hash mismatch "
                f"(stored: {block.get('hash', 'MISSING')[:12]}…, "
                f"expected: {expected_hash[:12]}…)"
            )

        # --- 2. Verify linkage to previous block ---
        if i == 0:
            # Genesis block must reference the well-known genesis hash
            if block.get("previous_hash") != GENESIS_HASH:
                tampered.append(block["index"])
                violations.append(
                    f"Block #0 (Genesis) has an invalid previous_hash — "
                    f"chain anchor has been tampered!"
                )
        else:
            prev_block = chain[i - 1]
            if block.get("previous_hash") != prev_block.get("hash"):
                tampered.append(block["index"])
                violations.append(
                    f"Block #{block['index']} — broken chain link "
                    f"(previous_hash does not match Block #{prev_block['index']} hash)"
                )

    # Deduplicate tampered list while preserving order
    seen = set()
    unique_tampered = [x for x in tampered if not (x in seen or seen.add(x))]

    return {
        "valid": len(unique_tampered) == 0,
        "total_blocks": len(chain),
        "tampered_blocks": unique_tampered,
        "violations": violations,
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
