# Contributing

Bug reports, ideas and pull requests are welcome. For a security problem, follow [SECURITY.md](SECURITY.md) instead of opening an issue.

**This software deletes files for good.** Try changes only on sample files, in a virtual machine or a throwaway folder.

## Set up

Follow "Run locally" in the [README](README.md#run-locally-development). The desktop app needs Python 3.10+ with tkinter and no other packages:

```bash
python3 secure-data-wipe-agent/secure_data_wipe_agent.py
```

## Test

| What | Command | Needs |
|---|---|---|
| Security tests | `npm test` in `secure-data-wipe/` | Node.js 22.13+ |
| Everything, with both agents and a real wipe of sample files | `test-local.bat` on Windows, or the two commands at the top of `docker-compose.test.yml` | Docker |
| Same version everywhere | `node secure-data-wipe/scripts/check-version.js` | Node.js |

GitHub runs all of these on every pull request, and also builds and tests the Windows and Linux installers.

## Rules for changes

- Keep a pull request to one subject, and add or update a test when behavior changes.
- The agents use only Python's standard library. The background agent must keep working on Python 3.8.
- Never weaken a safety check (protected folders, typed confirmation, read-back verification, code on the computer) without discussing it in an issue first.
- After changing `WipeRegistry.sol`, run `npm run compile-contract` in `secure-data-wipe/` and commit the new `WipeRegistry.json`.
- Never commit `.env`, `agent_state.json`, `agent_config.json`, databases or certificates.
- Add a line to [CHANGELOG.md](CHANGELOG.md) for anything a user would notice.

## Release (maintainers)

1. Set the same version in both `package.json` files, their `package-lock.json` files and `APP_VERSION` in both agents (the background agent adds `-svc`). Run the version check above.
2. Update the changelog and merge to `main`.
3. On the Actions page, run the **Release** workflow by hand. This rehearsal builds and tests everything and checks the Docker Hub sign-in, but publishes nothing.
4. Push a tag with that version, such as `v0.9.0-beta`. GitHub tests everything again, publishes both Docker images to Docker Hub and puts the installers on the Releases page. A version with a `-` is marked as a pre-release and does not become the `latest` image.

The workflow needs two settings under **Settings > Secrets and variables > Actions**: the variable `DOCKERHUB_USERNAME`, and the secret `DOCKERHUB_TOKEN`, a Docker Hub access token with "Read & Write".

By contributing, you agree that your contribution is under the project's [license](LICENSE).
