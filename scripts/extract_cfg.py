import sys
from pathlib import Path


# Add project root to Python path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))


from src.cfg.extractor import extract_cfg


def main():

    if len(sys.argv) != 2:
        print("Usage:")
        print("python scripts/extract_cfg.py <path_to_exe>")
        sys.exit(1)

    input_file = Path(sys.argv[1])

    # Output filename
    output_file = (
        PROJECT_ROOT
        / "data"
        / "processed"
        / f"{input_file.stem}_cfg.json"
    )

    try:

        extract_cfg(
            str(input_file),
            str(output_file)
        )

    except Exception as error:

        print()
        print("[ERROR] CFG extraction failed")
        print(error)

        sys.exit(1)


if __name__ == "__main__":
    main()