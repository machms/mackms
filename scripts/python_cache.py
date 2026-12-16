"""Reuse matching signed Python components from the last successful release."""
import filecmp
from pathlib import Path
import re
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory

from package_dmg import BUILD, DEVELOPER_ID


def architectures(path):
    return subprocess.check_output(["lipo", "-archs", path], text=True).split()


def verify_component(path, identity, team, arches):
    identifier = f"dev.machms.{team}.python" if path.name == "kms-python" else path.stem
    requirement = (
        f'-R=anchor apple generic and {DEVELOPER_ID} and certificate leaf = H"{identity}"'
        f' and certificate leaf[subject.OU] = "{team}" and identifier "{identifier}"'
        ' and ! (entitlement["com.apple.security.get-task-allow"] exists)'
    )
    subprocess.run(["codesign", "--verify", "--strict", "--all-architectures", requirement, path],
                   check=True, capture_output=True)
    for arch in arches:
        details = subprocess.check_output(["codesign", "-dvvv", "--arch", arch, path],
                                          stderr=subprocess.STDOUT, text=True)
        if "\nTimestamp=" not in details or "(runtime)" not in details:
            return False
    return True


def same_code(fresh, signed, arches, work):
    # Allocate identical empty signature slots in scratch files. Simply removing
    # signatures can leave different __LINKEDIT sizes after timestamping.
    slots = [arg for arch in arches for arg in ("-a", arch, "32768")]
    for source, output in ((fresh, "fresh"), (signed, "cached")):
        subprocess.run(["codesign_allocate", "-i", source, *slots, "-o", work / output],
                       check=True, capture_output=True)
    return filecmp.cmp(work / "fresh", work / "cached", shallow=False)


def restore(component, previous, identity, team):
    if not previous.is_file() or previous.is_symlink():
        return False
    if not re.fullmatch(r"[0-9a-fA-F]{40}", identity) or not re.fullmatch(r"[A-Z0-9]{10}", team):
        return False
    # Verify the copy that will actually be installed. Never modify the old app.
    with TemporaryDirectory(dir=component.parent) as tmp:
        work = Path(tmp)
        candidate = work / component.name
        try:
            shutil.copy(previous, candidate)
            arches = architectures(component)
            if not arches or arches != architectures(candidate):
                return False
            if not verify_component(candidate, identity, team, arches):
                return False
            if not same_code(component, candidate, arches, work):
                return False
        except (OSError, subprocess.CalledProcessError):
            return False
        candidate.replace(component)
        return True


if __name__ == "__main__":
    dest, identity, team, target = sys.argv[1:]
    component = Path(target)
    previous = BUILD / "release" / "MacKMS.app" / "Contents" / component.relative_to(dest)
    print("hit" if restore(component, previous, identity, team) else "miss")
