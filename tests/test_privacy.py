"""Tests for the privacy filter module (OBSIDIAN_DENY_TAGS)."""

import os
import pytest
from unittest.mock import AsyncMock, MagicMock


class TestGetDenyTags:
    """Tests for get_deny_tags()."""

    def test_empty_when_not_set(self):
        os.environ.pop("OBSIDIAN_DENY_TAGS", None)
        from obsidian_mcp.utils.privacy import get_deny_tags
        assert get_deny_tags() == []

    def test_single_tag(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import get_deny_tags
        tags = get_deny_tags()
        assert tags == ["private"]

    def test_comma_separated(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private,secret, confidential"
        from obsidian_mcp.utils.privacy import get_deny_tags
        tags = get_deny_tags()
        assert tags == ["private", "secret", "confidential"]

    def test_strips_whitespace(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = " private , secret "
        from obsidian_mcp.utils.privacy import get_deny_tags
        tags = get_deny_tags()
        assert tags == ["private", "secret"]

    def test_empty_string_returns_empty(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = ""
        from obsidian_mcp.utils.privacy import get_deny_tags
        assert get_deny_tags() == []


class TestIsNoteRestricted:
    """Tests for is_note_restricted()."""

    def test_disabled_when_no_env(self):
        os.environ.pop("OBSIDIAN_DENY_TAGS", None)
        from obsidian_mcp.utils.privacy import is_note_restricted
        assert not is_note_restricted(["private"])
        assert not is_note_restricted([])
        assert not is_note_restricted(None)

    def test_exact_match(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import is_note_restricted
        assert is_note_restricted(["private"])
        assert not is_note_restricted(["project"])

    def test_any_tag_matches(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import is_note_restricted
        assert is_note_restricted(["project", "private"])

    def test_hierarchical_last_segment(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import is_note_restricted
        assert is_note_restricted(["visibility/private"])

    def test_hierarchical_first_segment(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import is_note_restricted
        assert is_note_restricted(["private/secret"])

    def test_hierarchical_middle_segment(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import is_note_restricted
        assert is_note_restricted(["a/private/b"])

    def test_hierarchical_no_match(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import is_note_restricted
        assert not is_note_restricted(["visibility/public"])

    def test_multiple_deny_tags(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private,secret"
        from obsidian_mcp.utils.privacy import is_note_restricted
        assert is_note_restricted(["secret"])
        assert is_note_restricted(["private"])
        assert not is_note_restricted(["public"])

    def test_precomputed_deny_list(self):
        os.environ.pop("OBSIDIAN_DENY_TAGS", None)
        from obsidian_mcp.utils.privacy import is_note_restricted
        assert is_note_restricted(["private"], deny_tags=["private"])
        assert not is_note_restricted(["private"], deny_tags=[])


class TestRequireNoteAccessible:
    """Tests for require_note_accessible()."""

    def test_raises_on_restricted(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import require_note_accessible
        with pytest.raises(ValueError, match="Access denied"):
            require_note_accessible(["private"])

    def test_silent_on_allowed(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import require_note_accessible
        # Should not raise
        require_note_accessible(["project"])

    def test_silent_when_disabled(self):
        os.environ.pop("OBSIDIAN_DENY_TAGS", None)
        from obsidian_mcp.utils.privacy import require_note_accessible
        require_note_accessible(["private"])  # no-op


class TestGetDenyMessage:
    """Tests for get_deny_message()."""

    def test_default_message(self):
        os.environ.pop("OBSIDIAN_DENY_MESSAGE", None)
        from obsidian_mcp.utils.privacy import get_deny_message
        assert "Access denied" in get_deny_message()

    def test_custom_message(self):
        os.environ["OBSIDIAN_DENY_MESSAGE"] = "custom msg"
        from obsidian_mcp.utils.privacy import get_deny_message
        assert get_deny_message() == "custom msg"


@pytest.mark.asyncio
class TestFilterRestrictedResults:
    """Tests for filter_restricted_results()."""

    async def test_noop_when_disabled(self):
        os.environ.pop("OBSIDIAN_DENY_TAGS", None)
        from obsidian_mcp.utils.privacy import filter_restricted_results

        mock_vault = MagicMock()
        results = [{"path": "a.md"}, {"path": "b.md"}]
        filtered = await filter_restricted_results(mock_vault, results)
        assert filtered is results  # same object, no filter

    async def test_filters_restricted(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import filter_restricted_results

        restricted = MagicMock()
        restricted.metadata.tags = ["private"]
        allowed = MagicMock()
        allowed.metadata.tags = ["project"]

        mock_vault = MagicMock()
        mock_vault.read_note = AsyncMock(side_effect=[restricted, allowed])

        results = [{"path": "secret.md"}, {"path": "ok.md"}]
        filtered = await filter_restricted_results(mock_vault, results)
        assert len(filtered) == 1
        assert filtered[0]["path"] == "ok.md"

    async def test_excludes_on_read_error(self):
        os.environ["OBSIDIAN_DENY_TAGS"] = "private"
        from obsidian_mcp.utils.privacy import filter_restricted_results

        mock_vault = MagicMock()
        mock_vault.read_note = AsyncMock(side_effect=FileNotFoundError("gone"))

        results = [{"path": "deleted.md"}]
        filtered = await filter_restricted_results(mock_vault, results)
        assert filtered == []
