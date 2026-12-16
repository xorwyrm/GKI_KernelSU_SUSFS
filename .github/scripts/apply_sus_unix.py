#!/usr/bin/env python3
"""Add SUSFS sus_unix support built into the GKI kernel (not as an LKM).

Ports the sus_unix layer from ymuuuu/susfs4ksu-for-lkm (feat/sus-unix-abstract)
to the built-in SUSFS kernel integration used by WildKernels:
  * /proc/susfs_unix control node (root-only): add/del/clear abstract AF_UNIX names
  * connect() check in __sys_connect_file() returning -ECONNREFUSED for hidden
    abstract listeners when the caller is an unmounted app process
"""

from pathlib import Path
import sys


def patch_file(path: Path, replacements):
    text = path.read_text()
    if "SUS_UNIX_PATCH_APPLIED" in text:
        raise SystemExit(f"ERROR: {path} already has sus_unix applied")
    for old, new, label in replacements:
        count = text.count(old)
        if count != 1:
            raise SystemExit(f"ERROR: anchor {label!r} matched {count} time(s) in {path}")
        text = text.replace(old, new, 1)
    path.write_text(text)
    print(f"[+] patched {path}")


SUS_UNIX_BLOCK = r'''/* SUS_UNIX_PATCH_APPLIED */
/*
 * sus_unix: hide abstract AF_UNIX listeners from app connect().
 *
 * Abstract unix sockets have no inode, so sus_path cannot hide them.  For an
 * unmounted app process, a connect() to a listed abstract name on an AF_UNIX
 * socket answers -ECONNREFUSED, which is what unix_find_other() answers when
 * nobody has bound the name.  Root/ksu and non-listed names are unchanged.
 *
 * Control node: /proc/susfs_unix (root-only)
 *   echo "add jdwp-control" > /proc/susfs_unix
 *   echo "del jdwp-control" > /proc/susfs_unix
 *   echo clear              > /proc/susfs_unix
 *   cat /proc/susfs_unix
 */
#define SUSFS_SUS_UNIX_MAX 16
#define SUSFS_SUS_UNIX_NAME_MAX (UNIX_PATH_MAX - 1)

struct susfs_sus_unix_name {
	int len;
	char name[SUSFS_SUS_UNIX_NAME_MAX];
};

static struct susfs_sus_unix_name susfs_sus_unix_names[SUSFS_SUS_UNIX_MAX];
static int susfs_sus_unix_count;
static DEFINE_SPINLOCK(susfs_sus_unix_lock);
static atomic_t susfs_sus_unix_checked = ATOMIC_INIT(0);
static atomic_t susfs_sus_unix_hidden = ATOMIC_INIT(0);
static struct proc_dir_entry *susfs_sus_unix_proc;

static bool susfs_sus_unix_name_hidden(const char *name, int len)
{
	bool hidden = false;
	int i;

	spin_lock(&susfs_sus_unix_lock);
	for (i = 0; i < susfs_sus_unix_count; i++) {
		if (susfs_sus_unix_names[i].len == len &&
		    !memcmp(susfs_sus_unix_names[i].name, name, len)) {
			hidden = true;
			break;
		}
	}
	spin_unlock(&susfs_sus_unix_lock);
	return hidden;
}

bool susfs_sus_unix_should_hide(struct socket *sock, const struct sockaddr *addr, int addrlen)
{
	const struct sockaddr_un *sun = (const struct sockaddr_un *)addr;
	int name_len;

	if (!READ_ONCE(susfs_sus_unix_count))
		return false;
	if (!susfs_is_current_proc_umounted_app())
		return false;
	if (!sock || !sock->ops || sock->ops->family != AF_UNIX)
		return false;
	if (!sun || addrlen <= (int)offsetof(struct sockaddr_un, sun_path) + 1 ||
	    addrlen > (int)sizeof(struct sockaddr_un))
		return false;
	if (sun->sun_family != AF_UNIX || sun->sun_path[0] != '\0')
		return false;

	atomic_inc(&susfs_sus_unix_checked);
	name_len = addrlen - (int)offsetof(struct sockaddr_un, sun_path) - 1;
	if (!susfs_sus_unix_name_hidden(sun->sun_path + 1, name_len))
		return false;

	atomic_inc(&susfs_sus_unix_hidden);
	return true;
}

static int susfs_sus_unix_add(const char *name, int len)
{
	int i, ret = 0;

	if (len <= 0 || len > SUSFS_SUS_UNIX_NAME_MAX)
		return -EINVAL;

	spin_lock(&susfs_sus_unix_lock);
	for (i = 0; i < susfs_sus_unix_count; i++) {
		if (susfs_sus_unix_names[i].len == len &&
		    !memcmp(susfs_sus_unix_names[i].name, name, len))
			goto out;
	}
	if (susfs_sus_unix_count >= SUSFS_SUS_UNIX_MAX) {
		ret = -ENOSPC;
		goto out;
	}
	memcpy(susfs_sus_unix_names[susfs_sus_unix_count].name, name, len);
	susfs_sus_unix_names[susfs_sus_unix_count].len = len;
	WRITE_ONCE(susfs_sus_unix_count, susfs_sus_unix_count + 1);
	SUSFS_LOGI("sus_unix: added abstract name '%s'\n", name);
out:
	spin_unlock(&susfs_sus_unix_lock);
	return ret;
}

static int susfs_sus_unix_del(const char *name, int len)
{
	int i, ret = -ENOENT;

	spin_lock(&susfs_sus_unix_lock);
	for (i = 0; i < susfs_sus_unix_count; i++) {
		if (susfs_sus_unix_names[i].len == len &&
		    !memcmp(susfs_sus_unix_names[i].name, name, len)) {
			susfs_sus_unix_names[i] = susfs_sus_unix_names[susfs_sus_unix_count - 1];
			WRITE_ONCE(susfs_sus_unix_count, susfs_sus_unix_count - 1);
			ret = 0;
			break;
		}
	}
	spin_unlock(&susfs_sus_unix_lock);
	return ret;
}

static void susfs_sus_unix_clear(void)
{
	spin_lock(&susfs_sus_unix_lock);
	WRITE_ONCE(susfs_sus_unix_count, 0);
	spin_unlock(&susfs_sus_unix_lock);
}

static int susfs_sus_unix_show(struct seq_file *m, void *v)
{
	char name[SUSFS_SUS_UNIX_NAME_MAX + 1];
	int i;

	seq_printf(m, "# abstract names: %d/%d, hook=1, checked=%d, hidden=%d\n",
		   READ_ONCE(susfs_sus_unix_count), SUSFS_SUS_UNIX_MAX,
		   atomic_read(&susfs_sus_unix_checked),
		   atomic_read(&susfs_sus_unix_hidden));
	spin_lock(&susfs_sus_unix_lock);
	for (i = 0; i < susfs_sus_unix_count; i++) {
		memcpy(name, susfs_sus_unix_names[i].name, susfs_sus_unix_names[i].len);
		name[susfs_sus_unix_names[i].len] = '\0';
		seq_printf(m, "@%s\n", name);
	}
	spin_unlock(&susfs_sus_unix_lock);
	return 0;
}

static int susfs_sus_unix_open(struct inode *inode, struct file *file)
{
	return single_open(file, susfs_sus_unix_show, NULL);
}

static ssize_t susfs_sus_unix_write(struct file *file, const char __user *ubuf,
				    size_t len, loff_t *off)
{
	char buf[16 + SUSFS_SUS_UNIX_NAME_MAX];
	char *name;
	size_t n;
	int ret;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	n = strcspn(buf, "\n");
	buf[n] = '\0';

	if (!strcmp(buf, "clear")) {
		susfs_sus_unix_clear();
		return len;
	}
	if (!strncmp(buf, "add ", 4)) {
		name = buf + 4;
		if (*name == '@')
			name++;
		ret = susfs_sus_unix_add(name, strlen(name));
	} else if (!strncmp(buf, "del ", 4)) {
		name = buf + 4;
		if (*name == '@')
			name++;
		ret = susfs_sus_unix_del(name, strlen(name));
	} else {
		ret = -EINVAL;
	}
	return ret ? ret : len;
}

static const struct proc_ops susfs_sus_unix_proc_ops = {
	.proc_open = susfs_sus_unix_open,
	.proc_read = seq_read,
	.proc_write = susfs_sus_unix_write,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static void susfs_sus_unix_init(void)
{
#ifdef CONFIG_PROC_FS
	susfs_sus_unix_proc = proc_create("susfs_unix", 0600, NULL,
					  &susfs_sus_unix_proc_ops);
	if (!susfs_sus_unix_proc) {
		SUSFS_LOGE("failed to create /proc/susfs_unix\n");
	} else {
		SUSFS_LOGI("sus_unix: armed (connect hook, /proc/susfs_unix)\n");
	}
#endif
}

'''

HEADER_DECL = r'''/* sus_unix */
struct socket;
struct sockaddr;
bool susfs_sus_unix_should_hide(struct socket *sock, const struct sockaddr *addr, int addrlen);

/* SUS_UNIX_PATCH_APPLIED */
/* susfs_init */
'''


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: apply_sus_unix.py <kernel/common>")
    tree = Path(sys.argv[1])

    # net/socket.c: reject hidden abstract AF_UNIX connect()s. Keep the
    # declaration block-local and avoid adding any include so genksyms CRCs of
    # the existing net/socket.c exports stay identical to the stock tree.
    patch_file(tree / "net/socket.c", [
        (
            "\tsock = sock_from_file(file);\n"
            "\tif (!sock) {\n"
            "\t\terr = -ENOTSOCK;\n"
            "\t\tgoto out;\n"
            "\t}\n"
            "\n"
            "\terr =\n"
            "\t    security_socket_connect(sock, (struct sockaddr *)address, addrlen);\n",
            "\tsock = sock_from_file(file);\n"
            "\tif (!sock) {\n"
            "\t\terr = -ENOTSOCK;\n"
            "\t\tgoto out;\n"
            "\t}\n"
            "\n"
            "#ifdef CONFIG_KSU_SUSFS\n"
            "\t{\n"
            "\t\textern bool susfs_sus_unix_should_hide(struct socket *sock, const struct sockaddr *addr, int addrlen);\n"
            "\t\tif (susfs_sus_unix_should_hide(sock, (const struct sockaddr *)address, addrlen)) {\n"
            "\t\t\terr = -ECONNREFUSED;\n"
            "\t\t\tgoto out;\n"
            "\t\t}\n"
            "\t}\n"
            "#endif\n"
            "\n"
            "\terr =\n"
            "\t    security_socket_connect(sock, (struct sockaddr *)address, addrlen);\n",
            "net/socket.c connect hook",
        ),
    ])

    # fs/susfs.c: includes, implementation, init call
    patch_file(tree / "fs/susfs.c", [
        (
            "#include <linux/security.h>\n",
            "#include <linux/security.h>\n"
            "#include <linux/proc_fs.h>\n"
            "#include <linux/net.h>\n"
            "#include <linux/socket.h>\n"
            "#include <linux/un.h>\n"
            "#include <linux/atomic.h>\n"
            "#include <linux/spinlock.h>\n"
            "#include <linux/stddef.h>\n",
            "fs/susfs.c includes",
        ),
        (
            "/* susfs_init */\n",
            SUS_UNIX_BLOCK + "/* susfs_init */\n",
            "fs/susfs.c block",
        ),
        (
            "\tINIT_WORK(&susfs_extra_works, susfs_run_extra_works);\n",
            "\tINIT_WORK(&susfs_extra_works, susfs_run_extra_works);\n"
            "\tsusfs_sus_unix_init();\n",
            "fs/susfs.c init call",
        ),
    ])

    # include/linux/susfs.h: export the hook
    patch_file(tree / "include/linux/susfs.h", [
        (
            "/* susfs_init */\nvoid susfs_init(void);\n",
            HEADER_DECL + "void susfs_init(void);\n",
            "include/linux/susfs.h declaration",
        ),
    ])

    print("[+] sus_unix patch applied successfully")


if __name__ == "__main__":
    main()
