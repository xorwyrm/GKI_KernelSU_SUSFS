#!/usr/bin/env python3
"""Force-deny residual dirty SELinux query edges in SUSFS's app access-query path.

SUSFS already washes rules added by KernelSU/module policy, but crDroid's base policy
(or another non-recorded path) can still expose `shell -> su` and similar edges to the
app_zygote access oracle.  This only changes the result returned by
susfs_security_compute_av_user() (used by /sys/fs/selinux/access for UID >= 10000);
the real kernel policy and su/ksu behavior are untouched.
"""

from pathlib import Path
import sys


HELPER = r'''static bool susfs_query_edge_is_dirty(struct policydb *policydb, u32 s_type, u32 t_type)
{
	const char *sname, *tname;

	if (!policydb || !s_type || !t_type || !policydb->sym_val_to_name[SYM_TYPES])
		return false;
	if (s_type > policydb->p_types.nprim || t_type > policydb->p_types.nprim)
		return false;
	sname = policydb->sym_val_to_name[SYM_TYPES][s_type - 1];
	tname = policydb->sym_val_to_name[SYM_TYPES][t_type - 1];
	if (!sname || !tname)
		return false;
	if (!strcmp(sname, "shell") && !strcmp(tname, "su"))
		return true;
	if (!strcmp(sname, "system_server") && !strcmp(tname, "system_server"))
		return true;
	if (!strcmp(sname, "untrusted_app") &&
	    (!strcmp(tname, "ksu_file") || !strcmp(tname, "xposed_data")))
		return true;
	if (!strcmp(sname, "zygote") && !strcmp(tname, "adb_data_file"))
		return true;
	if (!strcmp(sname, "dex2oat") && !strcmp(tname, "dex2oat_exec"))
		return true;
	return false;
}

void susfs_security_compute_av_user(u32 ssid,
'''

ANCHOR_FUNC = "void susfs_security_compute_av_user(u32 ssid,\n"
ANCHOR_CALL = (
    "\tsusfs_spoof_avd_allowed_rcu(scontext->type, tcontext->type, tclass, &avd->allowed);\n"
)
REPLACEMENT_CALL = (
    "\tsusfs_spoof_avd_allowed_rcu(scontext->type, tcontext->type, tclass, &avd->allowed);\n"
    "\tif (susfs_query_edge_is_dirty(policydb, scontext->type, tcontext->type))\n"
    "\t\tavd->allowed = 0;\n"
)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: apply_selinux_query_spoof.py <kernel/common>")
    path = Path(sys.argv[1]) / "security/selinux/ss/services.c"
    text = path.read_text()
    if "susfs_query_edge_is_dirty" in text:
        raise SystemExit(f"ERROR: {path} already patched")
    if text.count(ANCHOR_FUNC) != 1:
        raise SystemExit(f"ERROR: function anchor matched {text.count(ANCHOR_FUNC)} in {path}")
    if text.count(ANCHOR_CALL) != 1:
        raise SystemExit(f"ERROR: call anchor matched {text.count(ANCHOR_CALL)} in {path}")
    text = text.replace(ANCHOR_FUNC, HELPER, 1)
    text = text.replace(ANCHOR_CALL, REPLACEMENT_CALL, 1)
    path.write_text(text)
    print(f"[+] patched {path} (force-deny residual dirty SELinux query edges)")


if __name__ == "__main__":
    main()
