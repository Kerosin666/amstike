#!/usr/bin/env python3
"""Session-only rootless bootstrap (/var/jb) host-side checks.

Verifies the shape of jb_bootstrap.{h,m} and its UI hookup without a
compiler: sandbox escape before any filesystem/spawn work, posix_spawn for
the child, path confinement of the tar extractor, no kernel writes, and the
Lara "Session Bootstrap" entry wired to the API.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
JB = (ROOT / "Cyanide/kexploit/jb_bootstrap.m").read_text(encoding="utf-8", errors="replace")
JBH = (ROOT / "Cyanide/kexploit/jb_bootstrap.h").read_text(encoding="utf-8", errors="replace")
LARA = (ROOT / "Cyanide/LaraViewController.m").read_text(encoding="utf-8", errors="replace")
LARAH = (ROOT / "Cyanide/LaraViewController.h").read_text(encoding="utf-8", errors="replace")
SVG = (ROOT / "Cyanide/SettingsViewController.m").read_text(encoding="utf-8", errors="replace")


def main():
    for sym in [
        "jb_bootstrap_ready",
        "jb_bootstrap_install",
        "jb_bootstrap_spawn",
        "jb_bootstrap_run",
        "jb_bootstrap_start",
        "jb_bootstrap_uninstall",
    ]:
        assert sym in JBH, f"missing declaration {sym}"
        assert sym in JB, f"missing definition {sym}"

    # Rootless location and markers.
    assert '"/private/var/jb"' in JB
    assert '"/private/var/jb/usr/bin/dpkg"' in JB
    assert '"/private/var/jb/usr/bin/apt-get"' in JB
    assert "jb_bootstrap_ready(void)" in JB

    # Every entry point escapes the sandbox first.
    for fn in ("jb_bootstrap_install", "jb_bootstrap_spawn", "jb_bootstrap_start",
               "jb_bootstrap_uninstall"):
        p = JB.index(f"bool {fn}(")
        body = JB[p:p + 700]
        assert "terminus_sbx_escape(" in body, f"{fn} must escape the sandbox first"

    # Spawn is posix_spawn with argv from the caller and a wait.
    assert "posix_spawn(" in JB
    assert "waitpid(" in JB and "WIFEXITED" in JB
    assert "extern char **environ;" in JB
    # argv builder: argv[0] is the basename, caller args follow.
    assert "strrchr(executable, '/')" in JB
    assert "calloc(nargs + 2" in JB

    # Tar extractor: confined paths, no device nodes, gzip refused clearly.
    assert "JBSafeJoin" in JB and "JBMakeParents" in JB and "JBTarExtract" in JB
    assert 'name[0] == \'/\'' in JB
    assert 'isEqualToString:@".."' in JB
    assert "gzip-compressed" in JB
    assert "type == '3' || type == '4' || type == '6'" in JB

    # No kernel writes, no CS/trustcache patches (comments may say "no ...").
    code = "\n".join(l for l in JB.splitlines() if not l.lstrip().startswith("//"))
    for forbidden in ("kwrite", "trustcache", "cs_enforcement", "P_PLATFORM", "krw_kwrite"):
        assert forbidden not in code, f"bootstrap must not touch {forbidden}"

    # UI hookup: enum + title + rows + action + tool list.
    assert "LaraToolBootstrap" in LARAH
    assert "Session Bootstrap" in LARA
    assert "jb_bootstrap_ready()" in LARA
    assert "jb_bootstrap_start(" in LARA
    assert 'rootfs.tar' in LARA
    assert 'LaraToolBootstrap' in SVG
    assert 'Session Bootstrap' in SVG

    # ios27_availability must not block the new tool (it is the iOS 27 path).
    assert 'lara(LaraToolBootstrap)' not in SVG

    print("PASS: jb_bootstrap session rootless bootstrap")


if __name__ == "__main__":
    main()
