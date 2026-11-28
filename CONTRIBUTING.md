# Contributing to Amira Solo

Thank you for helping. Bug reports, fixes, documentation and new features are
all welcome.

## Before you start

- **Bugs:** open an issue with what you did, what happened and what you
  expected, plus the Solo version, the Ubuntu version and the relevant lines
  from `journalctl -u amira-solo`.
- **Features:** open an issue first to discuss larger changes, so nobody spends
  time on something that won't be merged.
- **Security problems:** never in public issues; see [SECURITY.md](SECURITY.md).

## Development

- Backend: `cd backend && cargo build && cargo test`.
- Frontend: `cd frontends/solo && npm ci && npm run check && npm run build`.
- Keep pull requests focused: one change per pull request, with tests for
  backend logic where practical.
- Commands the panel runs as root go through the sudoers rules in
  `installer/solo/lib/sudoers.sh`. A change that needs a new root command must
  add the narrowest rule that works, and say why in the pull request.
- Treat everything a user or a website sends as untrusted: validate input,
  quote shell arguments, and never build Nginx, Postfix or shell text from
  unchecked values.

## Contributor License Agreement

Before we can merge your first pull request, you sign the
[Contributor License Agreement](CLA.md) once: write this sentence in the pull
request (in its description or a comment):

> I have read the CLA Document and I hereby sign the CLA

A maintainer records your signature before merging. (There is no CLA bot in
this repository yet: it would need a workflow that runs with write access on
pull requests from forks, which we do not add without pinning and review.)
You keep the copyright to your
work. The agreement lets AmiraTech (Multimedia & Technology Solutions Sole Co., LTD) distribute your contribution under the
AGPLv3 in this repository and also in its commercial editions (Solo Full and
Amira Agency), which is what keeps the Community edition funded.

## License

By contributing, you agree that your contribution is licensed under the
[GNU AGPLv3](LICENSE) in this repository, and under the terms of the CLA.
