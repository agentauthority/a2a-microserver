from pathlib import Path


def test_readme_configures_the_agent_id_inbox():
    readme = Path(__file__).resolve().parents[1] / "README.md"
    rows = readme.read_text(encoding="utf-8").splitlines()
    address_row = next(
        line for line in rows if line.startswith("| `A2A_AGENT_ADDRESS` |")
    )

    assert "`a/<agent ID>`" in address_row
