"""Privacy filter utility for Obsidian MCP server.

Controls AI access to notes based on frontmatter tags.
Opt-in via OBSIDIAN_DENY_TAGS environment variable.
"""

import os
from typing import List, Optional, Dict, Any


def get_deny_tags() -> List[str]:
    """Get the list of tags that mark notes as restricted.

    Reads from OBSIDIAN_DENY_TAGS (comma-separated).
    Returns empty list if not set (feature disabled).
    """
    env_val = os.getenv("OBSIDIAN_DENY_TAGS", "")
    if not env_val:
        return []
    return [tag.strip() for tag in env_val.split(",") if tag.strip()]


def is_note_restricted(
    note_tags: Optional[List[str]] = None,
    deny_tags: Optional[List[str]] = None,
) -> bool:
    """Check if a note should be restricted based on its tags.

    Args:
        note_tags: The note's tags (from frontmatter).
        deny_tags: Pre-computed deny list (fetches from env if None).

    Returns:
        True if the note should be inaccessible to AI, False otherwise.
    """
    if note_tags is None:
        note_tags = []

    if deny_tags is None:
        deny_tags = get_deny_tags()

    if not deny_tags:
        return False

    for tag in note_tags:
        # Exact match
        if tag in deny_tags:
            return True
        # Hierarchical tag match: any segment matches a deny tag
        # e.g. "visibility/private" matches deny "private"
        segments = tag.split("/")
        if any(seg in deny_tags for seg in segments):
            return True

    return False


def get_deny_message() -> str:
    """Get the error message for restricted notes."""
    return os.getenv(
        "OBSIDIAN_DENY_MESSAGE", "Access denied: note is restricted"
    )


def require_note_accessible(
    note_tags: Optional[List[str]] = None,
    deny_tags: Optional[List[str]] = None,
) -> None:
    """Raise ValueError if the note is restricted.

    Convenience that combines is_note_restricted + get_deny_message
    into a single assertion call. Used by all read/write tools.

    Args:
        note_tags: The note's tags (from frontmatter).
        deny_tags: Pre-computed deny list (fetches from env if None).

    Raises:
        ValueError: If the note is restricted.
    """
    if is_note_restricted(note_tags, deny_tags):
        raise ValueError(get_deny_message())


async def filter_restricted_results(
    vault,
    results: List[Dict[str, Any]],
    deny_tags: Optional[List[str]] = None,
) -> List[Dict[str, Any]]:
    """Filter out restricted notes from search/list results.

    Reads each note's frontmatter tags and removes entries whose tags
    match any deny tag. Skipped silently when OBSIDIAN_DENY_TAGS is not set.

    Args:
        vault: ObsidianVault instance.
        results: List of result dicts, each with a 'path' key.
        deny_tags: Pre-computed deny list (fetches from env if None).

    Returns:
        Filtered list of result dicts.
    """
    if deny_tags is None:
        deny_tags = get_deny_tags()

    if not deny_tags:
        return results

    filtered = []
    for item in results:
        try:
            note = await vault.read_note(item["path"])
            if not is_note_restricted(note.metadata.tags, deny_tags):
                filtered.append(item)
        except Exception:
            # If we can't read the note (e.g. it was deleted), exclude it
            continue

    return filtered
