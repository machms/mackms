"""Advance the patch and build numbers once per change, independently of packaging."""
from pathlib import Path
import re


def read_field(text, name, pattern):
    matches = re.findall(rf"^\s*{name} = ({pattern});$", text, re.MULTILINE)
    if len(matches) != 1:
        raise SystemExit(f"无法确定唯一的 {name}")
    return matches[0]


def bump_patch(root):
    project = root / "macos/KMS.xcodeproj/project.pbxproj"
    cli = root / "main.go"
    settings, source = project.read_text(), cli.read_text()
    version = read_field(settings, "MARKETING_VERSION", r"[0-9]+\.[0-9]+\.[0-9]+")
    build = read_field(settings, "CURRENT_PROJECT_VERSION", r"[0-9]+")
    prefix, patch = version.rsplit(".", 1)
    new_version = f"{prefix}.{int(patch) + 1}"
    new_build = int(build) + 1
    # Direct Go builds use the fallback. Packaged builds use the signed app's version.
    fallback = f'var buildVersion = "{version}-beta-dev"'
    if source.count(fallback) != 1:
        raise SystemExit("mkms 默认版本与 Xcode 版本不一致，未修改文件")
    settings = settings.replace(f"MARKETING_VERSION = {version};", f"MARKETING_VERSION = {new_version};")
    settings = settings.replace(f"CURRENT_PROJECT_VERSION = {build};", f"CURRENT_PROJECT_VERSION = {new_build};")
    project.write_text(settings)
    cli.write_text(source.replace(fallback, fallback.replace(version, new_version)))
    return new_version, new_build


if __name__ == "__main__":
    version, build = bump_patch(Path(__file__).resolve().parents[1])
    print(f"MacKMS {version}-beta · build {build}")
