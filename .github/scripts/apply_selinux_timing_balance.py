#!/usr/bin/env python3
"""Balance hidden-type and unknown-type SELinux context rejection timing.

SUSFS hides KernelSU types by finding them in the active policydb and then
checking SUS_TYPE_HLIST.  An unknown type string misses the policy lookup
earlier, so the hidden context is measurably slower than an ordinary invalid
context.  Duck Detector measures that side channel for `u:r:ksu:s0` versus an
unknown type on both /sys/fs/selinux/context and /proc/self/attr/current.

Keep both rejection paths doing the same work (one policy hit, one policy
miss, one SUS_TYPE_HLIST lookup) before returning -EINVAL.  Also mirror the
added hit/lookup work on the leading-newline bypass in
susfs_selinux_setprocattr so the App Zygote timing comparison keeps its
original baseline.  Hidden contexts remain rejected and real policy
enforcement is untouched.
"""

from pathlib import Path
import sys


SERVICES_ANCHOR = """#ifdef CONFIG_KSU_SUSFS
static int susfs_string_to_context_struct(struct policydb *pol,
"""

SERVICES_HELPER = """#ifdef CONFIG_KSU_SUSFS
void selinux_context_balance_lookup(void)
{
\tstruct selinux_policy *policy;
\tstruct type_datum *typdatum;

\trcu_read_lock();
\tpolicy = rcu_dereference(selinux_state.policy);
\tif (policy) {
\t\ttypdatum = symtab_search(&policy->policydb.p_types, "ksu");
\t\tif (typdatum && !typdatum->attribute)
\t\t\t(void)susfs_is_sus_type_rcu(typdatum->value);
\t}
\trcu_read_unlock();
}

static int susfs_string_to_context_struct(struct policydb *pol,
"""

TYPE_OLD = """\ttypdatum = symtab_search(&pol->p_types, scontextp);
\tif (typdatum && !typdatum->attribute) {
\t\tif (likely(susfs_is_sus_type_rcu(typdatum->value)))
\t\t\tgoto out;
\t\tgoto orig_flow;
\t}

\tgoto out;
"""

TYPE_NEW = """\ttypdatum = symtab_search(&pol->p_types, scontextp);
\tif (typdatum && !typdatum->attribute) {
\t\tif (likely(!susfs_is_sus_type_rcu(typdatum->value)))
\t\t\tgoto orig_flow;
\t\t/* Match the hidden-type rejection cost to an unknown type. */
\t\t(void)symtab_search(&pol->p_types, "__selinux_balance_miss__");
\t\tgoto out;
\t}

\t/* Match the unknown-type rejection cost to a hidden type. */
\ttypdatum = symtab_search(&pol->p_types, "ksu");
\tif (typdatum && !typdatum->attribute)
\t\t(void)susfs_is_sus_type_rcu(typdatum->value);
\tgoto out;
"""

SETPROC_START = """static int susfs_selinux_setprocattr(const char *name, void *value, size_t size)
{
"""
SETPROC_DECL = """extern void selinux_context_balance_lookup(void);

"""
SETPROC_BYPASS_PREFIX = "\t}\n\n"
SETPROC_BYPASS_NEW = (
    "\t} else {\n"
    "\t\t/* Match the normalized invalid-context timing on the bypass path. */\n"
    "\t\tselinux_context_balance_lookup();\n"
    "\t}\n"
    "\n"
)

MARKER = "selinux_context_balance_lookup"


def replace_once(text: str, old: str, new: str, label: str) -> str:
    count = text.count(old)
    if count != 1:
        raise SystemExit(f"ERROR: {label} matched {count} times")
    return text.replace(old, new, 1)


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: apply_selinux_timing_balance.py <kernel/common>")
    root = Path(sys.argv[1])
    services = root / "security/selinux/ss/services.c"
    hooks = root / "security/selinux/hooks.c"

    text = services.read_text()
    if MARKER in text:
        raise SystemExit(f"ERROR: {services} already patched")
    text = replace_once(text, SERVICES_ANCHOR, SERVICES_HELPER, "services helper anchor")
    text = replace_once(text, TYPE_OLD, TYPE_NEW, "hidden-type parser block")
    services.write_text(text)

    text = hooks.read_text()
    if MARKER in text:
        raise SystemExit(f"ERROR: {hooks} already patched")
    if text.count(SETPROC_START) != 1:
        raise SystemExit(
            f"ERROR: susfs_selinux_setprocattr definition matched {text.count(SETPROC_START)} times"
        )
    start = text.index(SETPROC_START)
    text = text[:start] + SETPROC_DECL + text[start:]
    start = text.index(SETPROC_START)
    creds_marker = "\tnew = prepare_creds();\n"
    creds = text.find(creds_marker, start)
    if creds < 0:
        raise SystemExit("ERROR: prepare_creds anchor not found in susfs_selinux_setprocattr")
    if text[creds - len(SETPROC_BYPASS_PREFIX):creds] != SETPROC_BYPASS_PREFIX:
        raise SystemExit("ERROR: bypass block anchor before prepare_creds did not match")
    text = (
        text[:creds - len(SETPROC_BYPASS_PREFIX)]
        + SETPROC_BYPASS_NEW
        + text[creds:]
    )
    hooks.write_text(text)

    print(f"[+] patched {services} and {hooks} (balanced hidden/invalid SELinux context rejection timing)")


if __name__ == "__main__":
    main()
