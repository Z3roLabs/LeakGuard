#!/usr/bin/env python3
"""
LeakGuard v1.0 — Z3roLabs
Proje klasöründeki token, API key ve gizli bilgileri tarayan hafif CLI aracı.
"""

import argparse
import os
import re
import sys
from pathlib import Path

# Taranmayacak klasörler ve uzantılar
IGNORED_DIRS = {
    ".git",
    "__pycache__",
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    ".idea",
    ".vscode",
}

IGNORED_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".svg", ".webp",
    ".mp4", ".mp3", ".wav", ".zip", ".rar", ".7z", ".exe",
    ".dll", ".pyc", ".pdf", ".ttf", ".woff", ".woff2",
}

# Yaygın sızıntı kalıpları (Regex)
PATTERNS = [
    ("Discord Bot Token", re.compile(r"[MN][A-Za-z\d]{23}\.[\w-]{6}\.[\w-]{27}")),
    ("Discord Webhook URL", re.compile(r"https://(?:ptb\.|canary\.)?discord\.com/api/webhooks/\d+/[A-Za-z0-9_-]+")),
    ("OpenAI API Key", re.compile(r"sk-[A-Za-z0-9]{20,}")),
    ("GitHub Token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("Google / Gemini API Key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("AWS Access Key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("Genel Şifre/Token Ataması", re.compile(r"(?i)(token|api_key|apikey|secret|password|passwd)\s*[:=]\s*['\"]([^'\"\s]{12,})['\"]")),
]

# Riskli dosya adları
SENSITIVE_FILENAMES = {".env", "config.json", "secrets.json", "credentials.json"}

DEFAULT_GITIGNORE = """# Z3roLabs LeakGuard tarafından önerildi
.env
.env.*
config.json
secrets.json
credentials.json
__pycache__/
*.pyc
node_modules/
.venv/
venv/
"""


def mask_secret(text: str) -> str:
    """Bulunan sırrı terminalde tam göstermemek için maskeler."""
    if len(text) <= 8:
        return "*" * len(text)
    return f"{text[:4]}{'*' * (len(text) - 8)}{text[-4:]}"


def scan_file(file_path: Path) -> list[dict]:
    findings = []
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except Exception:
        return findings

    for line_no, line in enumerate(content.splitlines(), start=1):
        for label, pattern in PATTERNS:
            for match in pattern.finditer(line):
                # Genel atama regex'inde gerçek değer 2. gruptadır
                raw_secret = match.group(2) if label == "Genel Şifre/Token Ataması" else match.group(0)
                # Yer tutucu değerleri (YOUR_TOKEN, example vb.) yoksay
                lowered = raw_secret.lower()
                if any(placeholder in lowered for placeholder in ("your_", "example", "buraya", "changeme", "xxx", "123456")):
                    continue
                findings.append({
                    "file": str(file_path),
                    "line": line_no,
                    "type": label,
                    "match": mask_secret(raw_secret),
                })
    return findings


def scan_directory(target: Path) -> tuple[list[dict], list[Path]]:
    all_findings = []
    sensitive_files = []

    for root, dirs, files in os.walk(target):
        dirs[:] = [d for d in dirs if d not in IGNORED_DIRS]
        for name in files:
            path = Path(root) / name
            if name.lower() in SENSITIVE_FILENAMES:
                sensitive_files.append(path)
            if path.suffix.lower() in IGNORED_EXTS:
                continue
            all_findings.extend(scan_file(path))

    return all_findings, sensitive_files


def fix_gitignore(target: Path) -> None:
    gitignore_path = target / ".gitignore"
    if not gitignore_path.exists():
        gitignore_path.write_text(DEFAULT_GITIGNORE, encoding="utf-8")
        print(f"[+] Yeni .gitignore oluşturuldu: {gitignore_path}")
        return

    existing = gitignore_path.read_text(encoding="utf-8", errors="ignore")
    missing = [line for line in DEFAULT_GITIGNORE.splitlines() if line.strip() and not line.startswith("#") and line not in existing]
    if not missing:
        print("[=] .gitignore zaten güncel görünüyor.")
        return

    with gitignore_path.open("a", encoding="utf-8") as f:
        f.write("\n# LeakGuard eklemeleri\n" + "\n".join(missing) + "\n")
    print(f"[+] .gitignore güncellendi ({len(missing)} kural eklendi).")


def main() -> int:
    parser = argparse.ArgumentParser(
        prog="leakguard",
        description="Z3roLabs LeakGuard — Proje içi token/API key sızıntı tarayıcısı.",
    )
    parser.add_argument("path", nargs="?", default=".", help="Taranacak klasör yolu (varsayılan: mevcut klasör)")
    parser.add_argument("--fix-gitignore", action="store_true", help="Eksik kuralları .gitignore dosyasına otomatik ekler")
    args = parser.parse_args()

    target = Path(args.path).resolve()
    if not target.exists():
        print(f"[!] Hata: Klasör bulunamadı: {target}")
        return 1

    print("=" * 55)
    print("  Z3roLabs LeakGuard v1.0")
    print(f"  Taranıyor: {target}")
    print("=" * 55)

    findings, sensitive_files = scan_directory(target)

    if sensitive_files:
        print("\n[!] Dikkat Edilmesi Gereken Hassas Dosyalar:")
        for sf in sensitive_files:
            print(f"    - {sf.relative_to(target)}")

    if not findings:
        print("\n[+] Temiz! Bilinen bir token veya API key sızıntısı bulunamadı.")
    else:
        print(f"\n[X] {len(findings)} OLASI SIZINTI BULUNDU:")
        for item in findings:
            rel_file = Path(item["file"]).relative_to(target)
            print(f"    - [{item['type']}] {rel_file}:{item['line']} -> {item['match']}")

    if args.fix_gitignore:
        print()
        fix_gitignore(target)

    return 1 if findings else 0


if __name__ == "__main__":
    sys.exit(main())
