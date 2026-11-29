"""
HoneyBot-IoT — seccomp profile for the attacker-facing containers (NFR-S-02, FR-SD-03).

Starts from Docker's own default profile (docker-default.json, moby/profiles) and removes
system calls a Python honeypot never needs but an attacker who escapes the emulation would
want: namespaces, mounting, kernel keyrings, ptrace/process memory access, BPF, perf,
io_uring, userfaultfd (common in kernel exploits) and handle-based file access.
The result, honeypot.json, is used with `security_opt: seccomp=...`. Re-create it with:

    python deploy/seccomp/make_profile.py
"""

import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
REMOVE = {
    # namespaces / container escape
    "unshare", "setns", "mount", "umount", "umount2", "pivot_root", "chroot", "fsopen", "fsmount", "fsconfig",
    "fspick", "move_mount", "open_tree", "mount_setattr",
    # debugging / reading other processes
    "ptrace", "process_vm_readv", "process_vm_writev", "kcmp", "pidfd_getfd", "personality",
    # kernel attack surface often used by exploits
    "bpf", "perf_event_open", "userfaultfd", "io_uring_setup", "io_uring_enter", "io_uring_register",
    "keyctl", "add_key", "request_key", "name_to_handle_at", "open_by_handle_at", "lookup_dcookie",
    "fanotify_init", "kexec_load", "kexec_file_load", "init_module", "finit_module", "delete_module",
    # host administration
    "acct", "quotactl", "quotactl_fd", "swapon", "swapoff", "syslog", "vhangup", "sethostname", "setdomainname",
    "mknod", "mknodat", "settimeofday", "clock_settime", "clock_adjtime", "adjtimex", "reboot",
}


def main():
    with open(os.path.join(HERE, "docker-default.json"), encoding="utf-8") as f:
        prof = json.load(f)
    removed = set()
    for rule in prof["syscalls"]:
        if rule.get("action") != "SCMP_ACT_ALLOW":
            continue
        keep = [n for n in rule["names"] if n not in REMOVE]
        removed |= set(rule["names"]) - set(keep)
        rule["names"] = keep
    prof["syscalls"] = [r for r in prof["syscalls"] if r["names"]]
    with open(os.path.join(HERE, "honeypot.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(prof, f, indent=1)
    print(f"honeypot.json: {len(removed)} system calls removed from Docker's default profile:")
    print(" ".join(sorted(removed)))


if __name__ == "__main__":
    main()
