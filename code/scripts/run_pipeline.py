"""Configure the local model endpoint before importing the archived pipeline."""
import os
from pathlib import Path

import _bootstrap


def main():
    config = Path(__file__).resolve().parents[1] / ".env"
    if config.exists():
        for line in config.read_text().splitlines():
            if line.strip() and not line.lstrip().startswith("#") and "=" in line:
                name, value = line.split("=", 1)
                os.environ.setdefault(name.strip(), value.strip())
    for kind, prefix in (("EXTRACTION", "LLAMACPP"), ("VERIFIER", "VERIFIER")):
        os.environ.setdefault(kind + "_BACKEND", "llamacpp")
        os.environ.setdefault(prefix + "_BASE_URL", os.getenv("LLM_BASE_URL", "http://127.0.0.1:8080/v1"))
        os.environ.setdefault(prefix + "_MODEL_NAME", os.getenv("LLM_MODEL", "local-model"))
    import main as cli
    return cli.main()


if __name__ == "__main__":
    raise SystemExit(main())
