// Bootstrap-lite / signature-bypass research on top of the active KRW session.
//
// Everything here is RAM-only: it lives until the process respawns or the
// device reboots. It does not touch the trustcache or kernel text (SPTM
// protects both), so it cannot install a persistent unsigned app.
//
// The probe is strictly read-only. The patch/restore entry points are not
// called from the run path; they exist for a later, separately reviewed step.

#ifndef bootstrap_lite_h
#define bootstrap_lite_h

#include <stdbool.h>
#include <stdint.h>

// Read-only probe entry points (run path).
void bootstrap_lite_log_state(void);
void bootstrap_lite_probe_name(const char *name);
void bootstrap_lite_probe(uint64_t proc);

// NOT called from the run path. RAM-only CS flag edits, kept for a later
// reviewed step.
bool bootstrap_lite_patch_proc(const char *name, uint32_t clearFlags,
                               uint32_t setFlags, bool *changed);
bool bootstrap_lite_patch_self(bool forcePlatform);
bool bootstrap_lite_restore_self(void);
bool bootstrap_lite_self_patched(void);

#endif /* bootstrap_lite_h */
