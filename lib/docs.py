"""The guides of docs/ as the pages serve --docs serves at /docs/, written to src/docs/ by tools/docs-html."""

from .context import ENV, ROOT, run, step

#: The Go program compiling the guides, a module of its own.
TOOL = ROOT / "tools/docs-html"


def docs(args):
    """Write the pages of the guides to src/docs/."""
    step("Writing the guides to src/docs/...")
    run("go", "run", ".", ROOT / "docs", ROOT / "src/docs", env={**ENV, "GOWORK": "off"}, cwd=TOOL)
