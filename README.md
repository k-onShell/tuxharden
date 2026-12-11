# TuxHarden

A read-only security audit for Linux, written in Bash. It can check the running
system or a mounted disk image, and it never changes anything.

## Checks

- **SSH**: root login, passwords, empty passwords, X11 forwarding
- **Accounts**: extra UID 0 accounts and empty passwords
- **Kernel**: address space randomization, pointer and log exposure, symlink protection
- **Network**: SYN cookies, ICMP redirects, source routing
- **Files**: permissions of `passwd`, `shadow`, `sudoers` and `sshd_config`

## Usage

Requires Bash 4 or later, awk and GNU coreutils.

```sh
sudo bash tuxharden.sh
sudo bash tuxharden.sh --root /mnt/image --format json
```

Exit codes: `0` no failures, `1` at least one failure, `2` usage error.

Checks that cannot run are reported as `UNKNOWN`, never as a pass. Kernel
settings are always `UNKNOWN` for a mounted image, because they only exist on a
running system.

## Design notes

OpenSSH uses the first value it finds for a keyword, not the last. TuxHarden
follows that rule, expands `Include` files and ignores `Match` blocks, which
only apply to some connections.

## Limitations

- When `sshd_config` does not set a keyword, the upstream OpenSSH default is assumed
- Settings inside `Match` blocks are not evaluated
- Covers a small set of important settings, not a full benchmark such as CIS

## Tests

```sh
bash tests/run.sh
```

The tests build fake root filesystems, so they need neither root nor Linux.

## License

MIT
