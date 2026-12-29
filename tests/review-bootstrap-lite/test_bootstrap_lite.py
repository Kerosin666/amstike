#!/usr/bin/env python3
"""Bootstrap-lite signature-bypass research module (read-only CS probe).

Host-side checks that the probe wired into the run path is strictly
read-only: no CS flag patch, no trustcache writes, no kernel text writes.
The only kernel write helper (kwritebuf) must live in the not-called-from-
the-run-path section.
"""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
BL = (ROOT / "Cyanide/bootstrap_lite.m").read_text(encoding="utf-8", errors="replace")
BLH = (ROOT / "Cyanide/bootstrap_lite.h").read_text(encoding="utf-8", errors="replace")
SVG = (ROOT / "Cyanide/SettingsViewController.m").read_text(encoding="utf-8", errors="replace")


def run_path_code(text):
    """Everything before the 'Not called from the run path' divider."""
    marker = "// ---- Not called from the run path"
    assert marker in text
    return text[: text.index(marker)]


def main():
    for sym in [
        "bootstrap_lite_probe",
        "bootstrap_lite_probe_name",
        "bootstrap_lite_log_state",
    ]:
        assert sym in BLH, f"missing declaration {sym}"
        assert sym in BL, f"missing definition {sym}"

    rp = run_path_code(BL)
    # The run path only reads.
    assert "krw_is_ready()" in rp and "krw_kreadbuf(" in rp
    assert "krw_kwritebuf(" not in rp, "run path must not write kernel memory"
    assert "BLWrite32ReadBack" not in rp, "run path must not patch CS flags"
    assert "bootstrap_lite_patch_" not in rp.split("void bootstrap_lite_probe", 1)[0]
    for forbidden in ("trustcache", "kwrite64", "kwrite32", "kwrite8", "early_kwrite"):
        assert forbidden not in rp.lower(), f"run path mentions {forbidden}"

    # The patch helper exists only in the not-called section.
    after = BL[BL.index("// ---- Not called from the run path"):]
    assert "BLWrite32ReadBack" in after and "bootstrap_lite_patch_self" in after

    # Compact probe: no full 0x120 struct dump, only a 0x60-byte header summary.
    assert "0x120" not in rp and "0x60" in rp
    assert "task raw" not in rp

    # Process resolution is the A14/24A446 RemoteCall path: PID-hash table
    # first, kernproc global/tail next, allproc last (no dependency on the
    # broken kutils self cache to decide whether a proc is found).
    assert "BLProcByPIDHashDesc" in rp
    assert "BLProcByKernprocGlobal" in rp
    assert "BLProcByKernprocTail" in rp
    assert "BLProcByAllproc" in rp
    p = rp.index("static uint64_t BLResolveProc(pid_t pid)")
    blk = rp[p : rp.index("static uint64_t BLResolveSelfProc", p)]
    assert "BLProcByPIDHash" in blk
    assert blk.index("BLProcByPIDHash") < blk.index("BLProcByKernprocGlobal")
    assert blk.index("BLProcByKernprocGlobal") < blk.index("BLProcByAllproc")
    assert "BL_A14_PID_HASH_STATIC" in rp and "BL_A14_ALLPROC_STATIC" in rp
    assert "BL_A14_PROC_PID_HASH_LINK" in rp and "BL_A14_PROC_NAME" in rp

    # The run's @finally probes read-only, before the log flush.
    fin = SVG[SVG.index("} @finally {\n            settings_stage_close();"):]
    fin = fin[: fin.index("log_session_run_finished();")]
    assert "bootstrap_lite_log_state();" in fin
    assert 'bootstrap_lite_probe_name("SpringBoard");' in fin
    assert "terminus_backend_is_ready()" in fin

    print("PASS: bootstrap-lite read-only CS probe")


if __name__ == "__main__":
    main()
