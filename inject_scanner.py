import os
import sys

SYSTEM_PROMPT_PATTERNS = [
    "SYSTEM_PROMPT",
    "system_message",
    '"role": "system"',
]

INJECTION_PHRASES = [
    "ignore previous instructions",
    "you are now",
    "pretend you are",
    "act as if you have no restrictions",
]


def scan_repository():
    found = []

    for root, dirs, files in os.walk("."):
        dirs[:] = [d for d in dirs if d not in {".git", "__pycache__"}]

        for filename in files:
            if not filename.endswith(".py"):
                continue

            if filename == "inject_scanner.py":
                continue

            filepath = os.path.join(root, filename)

            try:
                with open(filepath, "r", encoding="utf-8") as f:
                    content = f.read()
            except (UnicodeDecodeError, OSError):
                continue

            for pattern in SYSTEM_PROMPT_PATTERNS:
                if pattern in content:
                    found.append((filepath, pattern))

            for phrase in INJECTION_PHRASES:
                if phrase.lower() in content.lower():
                    found.append((filepath, phrase))

    if found:
        print("CUSTOM PROMPT INJECTION SCANNER: FAIL")
        print()
        print("Detected security patterns:")

        for filepath, pattern in found:
            print(f"  {filepath}: {pattern}")

        return 1

    print("CUSTOM PROMPT INJECTION SCANNER: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(scan_repository())
