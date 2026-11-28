# Security policy

Please report security problems privately, not in public issues.

- **Email:** security@amiratech.io
- **GitHub:** "Report a vulnerability" on the Security tab of this repository
  (private vulnerability reporting).

Tell us what you found, how to reproduce it, and which version you tested
(`amira-solo --version`). We confirm receipt within 3 working days and keep you
updated until it is fixed. We ask that you give us a reasonable time to release
a fix before you publish details, and we credit reporters who want to be named.

## Supported versions

Security fixes go into the latest release. An install of the official
package upgrades with `sudo amira-solo-upgrade --yes`. A panel built from this
repository upgrades from an updated checkout with
`sudo bash installer/solo/upgrade.sh --local` (`amira-solo-upgrade` would
replace it with the official package).

## Scope

The panel (backend and web UI), the installer, upgrader, sudoers rules and root
helpers in this repository. Problems in third-party software that the
installer sets up (MiraServe, Nginx, Postfix, Dovecot, PowerDNS, PHP and others) should go
to those projects, unless the problem is in how Amira configures them.
