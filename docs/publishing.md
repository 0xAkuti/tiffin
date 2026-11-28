# Publishing the repositories

`bao`, `bao-sdk` and `bao-apps` are ready to push but use the placeholder `OWNER` for the
GitHub account in URLs (SDK git dependency, default index, docs, workflows).

1. Create the three repositories under one account or organization.
2. Replace the placeholder everywhere, including `bao-apps/Cargo.lock`:

   ```sh
   A=<account>
   for r in bao bao-sdk bao-apps; do
       git -C $r grep -lE '(github\.com|github|githubusercontent\.com)[:/]OWNER/' |
           (cd $r && xargs sed -i -E "s#(github\.com|github|githubusercontent\.com)([:/])OWNER/#\1\2$A/#g")
   done
   ```

   (Only the URL placeholder: `baolib` has constants such as `OWNER_PERSIST`.)

   and commit (`chore: point urls at <account>`).
3. Push `bao-sdk` first (`bao-apps` depends on its commits as recorded in `Cargo.lock`), then
   `bao-apps`, then `bao`.
4. In `bao-apps`, add the secret `BAO_DEVELOPER_KEY` (contents of `bao/.keys/bao-dev.key`),
   then tag a release: `git tag v2026.12.01 && git push --tags`. The workflow checks that
   `index.json` names the key that signed the packages.
5. Check from a clean machine: `pipx install git+https://github.com/<account>/bao`,
   `bao search`, `bao install hello --ram`.

Later: publish `bao-manifest`, `bao-app`, `bao-package` and `cargo-bao` to crates.io (in that
order), then change the template's dependency from git to `bao-app = "0.1"`; publish the CLI
to PyPI as `bao-cli`.
