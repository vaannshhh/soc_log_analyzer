"""
Chain Store — Persistent JSON-backed blockchain storage
=======================================================
Handles loading / saving the block chain to `data/chain.json`.
On first run (or after a deliberate reset) a fresh genesis block is written.

Thread-safety note: the Flask dev server runs single-threaded; for production
use a proper database or add a threading.Lock around write operations.
"""

import json
import os
from modules.tamper_evident import create_genesis_block, create_block

CHAIN_FILE = os.path.join("data", "chain.json")


def _ensure_data_dir():
    os.makedirs("data", exist_ok=True)


def load_chain() -> list:
    """
    Load the chain from disk.
    If the file is missing or corrupt, seed a brand-new genesis block.
    """
    _ensure_data_dir()
    if os.path.exists(CHAIN_FILE):
        try:
            with open(CHAIN_FILE, "r", encoding="utf-8") as f:
                chain = json.load(f)
            if isinstance(chain, list) and len(chain) > 0:
                return chain
        except (json.JSONDecodeError, OSError):
            pass  # fall through to create fresh genesis

    # Create and persist genesis block
    genesis = create_genesis_block()
    chain = [genesis]
    _save_chain(chain)
    return chain


def _save_chain(chain: list):
    _ensure_data_dir()
    with open(CHAIN_FILE, "w", encoding="utf-8") as f:
        json.dump(chain, f, indent=2, default=str)


def append_log_to_chain(chain: list, log_data: dict) -> dict:
    """
    Append a new block for `log_data` to the in-memory chain and persist it.

    Returns the newly created block.
    """
    last_block = chain[-1]
    new_block = create_block(
        index=last_block["index"] + 1,
        log_data=log_data,
        previous_hash=last_block["hash"],
    )
    chain.append(new_block)
    _save_chain(chain)
    return new_block


def reset_chain() -> list:
    """
    Wipe the existing chain and create a fresh genesis block.
    Returns the new single-element chain.
    """
    genesis = create_genesis_block()
    chain = [genesis]
    _save_chain(chain)
    return chain


def get_chain_stats(chain: list) -> dict:
    """Return lightweight summary statistics about the current chain."""
    return {
        "total_blocks": len(chain),
        "genesis_hash": chain[0]["hash"] if chain else None,
        "latest_hash": chain[-1]["hash"] if chain else None,
        "latest_index": chain[-1]["index"] if chain else 0,
        "latest_timestamp": chain[-1]["timestamp"] if chain else None,
    }
