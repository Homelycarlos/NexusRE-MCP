"""Build dist/NexusRE-Setup.exe.  Needs git, CMake and Visual Studio with the C++ workload.

The current working tree (tracked and new files, minus .gitignore) is embedded
in the exe, so uncommitted changes are included.
"""
import os
import pathlib
import re
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parent.parent
BUILD = ROOT / "build" / "installer"


def git(*args, **env):
    return subprocess.run(["git", *args], cwd=ROOT, check=True, capture_output=True, text=True,
                          env={**os.environ, **env}).stdout.strip()


def vs_generator():
    """CMake's name for the newest Visual Studio that has the C++ compiler."""
    vswhere = pathlib.Path(os.environ["ProgramFiles(x86)"]) / "Microsoft Visual Studio/Installer/vswhere.exe"
    version = subprocess.run([str(vswhere), "-latest", "-products", "*", "-property", "installationVersion",
                              "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64"],
                             check=True, capture_output=True, text=True).stdout.strip()
    names = {"17": "Visual Studio 17 2022", "18": "Visual Studio 18 2026"}
    if version.split(".")[0] not in names:
        raise SystemExit("Install Visual Studio 2022 or newer with 'Desktop development with C++'.")
    return names[version.split(".")[0]]


def main():
    BUILD.mkdir(parents=True, exist_ok=True)
    payload = BUILD / "payload.zip"
    index = BUILD / "index"
    index.unlink(missing_ok=True)
    # A throwaway index lets us snapshot the working tree without touching the real one.
    env = {"GIT_INDEX_FILE": str(index)}
    git("read-tree", "HEAD", **env)
    git("add", "-A", **env)
    git("rm", "-r", "-q", "--cached", "--ignore-unmatch", "scratch", ".last_update", **env)
    tree = git("write-tree", **env)
    git("archive", "--format=zip", "-9", f"--output={payload}",
        f"--add-virtual-file=.version:{git('rev-parse', 'HEAD')}", tree)

    version = re.search(r'^version = "(.+?)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M).group(1)
    subprocess.run(["cmake", "-S", str(ROOT / "installer"), "-B", str(BUILD / "cmake"), "-G", vs_generator(), "-A", "x64",
                    f"-DPAYLOAD={payload.as_posix()}", f"-DNEXUSRE_VERSION={version}"], check=True)
    # --clean-first: resource compilers don't notice that the embedded zip changed.
    subprocess.run(["cmake", "--build", str(BUILD / "cmake"), "--config", "Release", "--clean-first"], check=True)
    out = ROOT / "dist" / "NexusRE-Setup.exe"
    out.parent.mkdir(exist_ok=True)
    shutil.copy2(BUILD / "cmake" / "Release" / "NexusRE-Setup.exe", out)
    print(f"\nBuilt {out} ({out.stat().st_size / 1024:.0f} KB, v{version})")


if __name__ == "__main__":
    main()
