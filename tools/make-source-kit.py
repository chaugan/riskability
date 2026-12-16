"""Bundle the delivery CLI and reference material for offline administrators."""
from pathlib import Path
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "app/riskability/appserver/static/scripts/riskability-sources.zip"
FILES = ["tools/riskability-send", "docs/data-sources.md", "docs/source-formats.md",
         "docs/source-delivery.md", "docs/source-api.md", "LICENSE"]


def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    with ZipFile(OUT, "w", compression=ZIP_DEFLATED) as kit:
        for name in FILES:
            kit.write(ROOT / name, Path(name).name)
        kit.writestr("README.txt", "Start with data-sources.md. For push or directory delivery, see "
                     "source-delivery.md and run python3 riskability-send --help.\n"
                     "This kit contains no site settings or credentials.\n")
    print("  built", OUT.name)


if __name__ == "__main__":
    main()
