# Publishing the repositories

`tiffin`, `tiffin-sdk`, `tiffin-apps` and `tiffin-web` are ready to push to `github.com/0xAkuti` (the URLs in code,
workflows and docs, `tiffin-apps/Cargo.lock` included, point there).

1. Create the four repositories under `0xAkuti`.
2. For another account (a fork), replace the account in the URLs only (`tiffinlib` has constants
   such as `OWNER_PERSIST`, and generic examples say `OWNER/REPO`):

   ```sh
   A=<account>
   for r in tiffin tiffin-sdk tiffin-apps tiffin-web; do
       git -C $r grep -lE '(github\.com|github|githubusercontent\.com)[:/]0xAkuti/' |
           (cd $r && xargs sed -i -E "s#(github\.com|github|githubusercontent\.com)([:/])0xAkuti/#\1\2$A/#g")
   done
   ```

3. Push `tiffin-sdk` first (`tiffin-apps` depends on its commits as recorded in `Cargo.lock`), then
   `tiffin-apps`, then `tiffin`, then `tiffin-web`.
4. In `tiffin-apps`, add the secret `TIFFIN_DEVELOPER_KEY` (contents of `tiffin/.keys/tiffin-dev.key`),
   then tag a release: `git tag v2026.12.01 && git push --tags`. The workflow checks that
   `index.json` names the key that signed the packages.
5. In `tiffin-web`, turn on Pages (Settings › Pages › Source: GitHub Actions; custom domain
   `tiffin.akuti.xyz`, a DNS `CNAME tiffin → 0xakuti.github.io`, then Enforce HTTPS). Its `pages`
   workflow mirrors the latest `tiffin-apps` release next to the site (browsers can't download
   release assets) and publishes `https://tiffin.akuti.xyz/`; it reruns every 6 hours
   to pick up new releases.
6. Check from a clean machine: `uv tool install tiffin` (or, before the PyPI release,
   `uv tool install git+https://github.com/0xAkuti/tiffin`),
   `tiffin search`, `tiffin install hello --ram`.

The SDK's crates (`tiffin-manifest`, `tiffin-dlmalloc`, `tiffin-app`, `tiffin-package`,
`cargo-tiffin`) go to crates.io from `tiffin-sdk`'s `publish` workflow: bump `version` in its
`Cargo.toml`, push, then tag `vVERSION`. New apps from `cargo tiffin new` depend on that release.

The CLI is published to PyPI as `tiffin` (its page is `README-pypi.md`) by the `pypi` workflow:
bump the version in `pyproject.toml` and `tools/tiffin_cli/__init__.py`, push, then tag
`git tag cli-vVERSION && git push origin cli-vVERSION`. The workflow checks that the tag and both
files agree, runs the CLI and age tests, builds the wheel and publishes it through PyPI's trusted
publishing (on PyPI, the `tiffin` project trusts repository `0xAkuti/tiffin`, workflow `pypi.yml`,
environment `pypi`; no token).
