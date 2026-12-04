"""Regression test for compact badge sizing in frontend VulnTable."""

from pathlib import Path


VULN_TABLE_PATH = (
    Path(__file__).resolve().parents[2]
    / "frontend"
    / "src"
    / "components"
    / "VulnTable.tsx"
)


def test_vuln_table_badges_prevent_line_height_inheritance_and_wrapping() -> None:
    """Ensure 10px badges in VulnTable set leading-none and whitespace-nowrap.

    Without leading-none, Tailwind's arbitrary `text-[10px]` inherits the
    parent table's `text-sm` 20px line-height, inflating badge height to ~25px.
    Without whitespace-nowrap, `CISA KEV` wraps onto two lines (~45px tall).
    """
    source = VULN_TABLE_PATH.read_text(encoding="utf-8")

    badge_lines = [
        line.strip()
        for line in source.splitlines()
        if "text-[10px]" in line
    ]

    assert len(badge_lines) == 4, f"Expected 4 compact 10px badges, found {len(badge_lines)}"
    for line in badge_lines:
        assert "leading-none" in line, f"Missing leading-none on badge: {line}"
        assert "whitespace-nowrap" in line, f"Missing whitespace-nowrap on badge: {line}"
