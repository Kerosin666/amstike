#!/usr/bin/env python3
"""iPhone 12 / 12 Pro (iPhone13,2 / iPhone13,3) A14/H13 support on 24A446.

The Beta 5 kernel-read/write core resolves the carrier from the kernelcache at
runtime; what remains target-specific is the A14/H13 RemoteCall offset table,
the admission of the two exact rows, the 39-bit kernel pointer handling and the
runtime proc_task derivation.
"""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OFF = (ROOT / "Cyanide/terminus/sources/krw/offsets_24a94425.h").read_text(encoding="utf-8", errors="replace")
DUO = (ROOT / "Cyanide/terminus/sources/krw/duo_milestone.m").read_text(encoding="utf-8", errors="replace")
BACK = (ROOT / "Cyanide/kexploit/terminus_backend.m").read_text(encoding="utf-8", errors="replace")
KUTILS = (ROOT / "Cyanide/kexploit/kutils.m").read_text(encoding="utf-8", errors="replace")
RC_LAYOUT = (ROOT / "Cyanide/terminus/sources/krw/rc_layout.m").read_text(encoding="utf-8", errors="replace")
MANIFEST = (ROOT / "Cyanide/terminus/sources/krw/target_profile.m").read_text(encoding="utf-8", errors="replace")
TARGET = "KRWDuoRemoteCallTarget24A446H13Phone13_3"


def main():
    assert TARGET in OFF, "A14/H13 RemoteCall target missing"
    row = OFF[: OFF.index(f"target = {TARGET};")].rsplit("else if", 1)[1]
    assert all(f'"iPhone13,{n}"' in row for n in (2, 3)) and '"24A446"' in row, row
    assert '"iPhone13,1"' not in row and '"iPhone13,4"' not in row, row

    block = re.search(
        r"if \(target == " + TARGET + r"\) \{\s*static dispatch_once_t once;.*?offsets = kKRWDuoRemoteCallOffsets24A94425;(.*?)if \(TerminusResolvedProcTaskOffset\)",
        OFF,
        re.S,
    )
    assert block, "A14 RemoteCall offsets block missing"
    actual = {}
    for m in re.finditer(r"offsets\.(\w+)\s*=\s*(?:UINT64_C\()?(0x[0-9a-fA-F]+|0)", block.group(1)):
        actual[m.group(1)] = int(m.group(2), 0)
    expected = {
        "allproc": 0xfffffff00ad34580,
        "pid_hash_descriptor": 0xfffffff00ad73288,
        "platform_task_policy": 0,
        "proc_ro": 0x18,
        "proc_ro_ucred": 0x30,
        "proc_pid": 0x60,
        "proc_name": 0x55c,
        "proc_task": 0,
        "proc_pid_hash_link": 0xa0,
        "proc_uthlist": 0x90,
        "proc_sigacts": 0x190,
        "proc_sigmask": 0x548,
        "proc_sigignore": 0x54c,
        "proc_sigcatch": 0x550,
        "task_threads": 0x50,
        "task_map": 0x28,
        "task_itk_space": 0x310,
        "task_exc_guard": 0x5f4,
        "task_map_access_flags": 0x6c8,
        "task_shared_region_slide": 0x624,
        "thread_task_threads": 0x3f8,
        "thread_t_tro": 0x408,
        "thread_options": 0xc8,
        "thread_machine_flags": 0x100,
        "thread_control_port": 0x440,
        "thread_machine_user_state": 0x110,
        "thread_machine_kstackptr": 0x150,
        "thread_machine_cpu_data": 0x1b0,
        "thread_rop_pid": 0x1c8,
        "thread_jop_pid": 0x1d0,
        "thread_mutex_lck_mtx_data": 0x430,
        "thread_ctid": 0x4e0,
        "thread_mach_exc_os_reason": 0x3a8,
        "thread_mach_exc_type": 0x3ac,
        "thread_mach_exc_code": 0x3b0,
        "thread_mach_exc_subcode": 0x3b8,
        "thread_ipc_active": 0x423,
        "thread_ast": 0x424,
        "thread_size": 0x588,
    }
    for key, value in expected.items():
        assert actual.get(key) == value, f"{key}: got {actual.get(key)!r}, expected {value:#x}"

    gate = BACK[BACK.index("// iPhone 12 (iPhone13,2) and iPhone 12 Pro"):]
    gate = gate[: gate.index("// A13 on 24A446 is admitted above")]
    assert '"iPhone13,2"' in gate and '"iPhone13,3"' in gate and '"24A446"' in gate
    assert '"iPhone13,1"' not in gate and '"iPhone13,4"' not in gate

    old = re.search(r"static BOOL RCIsOldKernelVALayout\(void\) \{(.*?)^\}", DUO, re.S | re.M)
    assert old and TARGET in old.group(1)
    derive = re.search(r"static void RCDeriveProcTaskOffset\(uint64_t proc\) \{(.*?)\n\}", DUO, re.S)
    assert derive and TARGET in derive.group(1)

    assert 'strncmp(profile, "iphone13,", 9) == 0' in KUTILS
    # The 39-bit path resolves the live shared-cache slide field instead of
    # trusting only the static table value (upstream 55d4c29 / 7c81469).
    assert 'KRWDuoRemoteCallTargetIsA13(KRWDuoRemoteCallCurrentTarget())' in RC_LAYOUT
    assert 'RCResolveSharedCacheSlide(&layout, NULL)' in RC_LAYOUT
    assert 'TerminusResolvedTaskSharedSlideOffset' in DUO
    assert 'slideOff = TerminusResolvedTaskSharedSlideOffset' in DUO

    for n, build in [(2, "24A446"), (3, "24A446")]:
        name = f"iphone13,{n}-{build}"
        assert f'.identifier = "{name}"' in MANIFEST, name

    print("PASS: A14/H13 RemoteCall offset table, admission and 39-bit handling")


if __name__ == "__main__":
    main()
