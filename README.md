# issuegap

A small Python tool that finds bugs in a repo which nobody has reported yet.

I got tired of opening a project, spotting something broken, and then finding out it was already discussed in issue #412 from three months ago. The opposite is worse: you stare at a suspicious line for an hour, unsure if it matters. `issuegap` tries to cut out both problems. It looks for a handful of bug patterns I keep running into, proves each one by running the code with bad input, and then checks GitHub so you only see the things that are still unreported.

It has no third-party dependencies. Python 3.11 or newer is enough.

## Install

From a checkout:

```sh
pip install .
issuegap version
```

Or run it without installing:

```sh
PYTHONPATH=src python -m issuegap version
```

## Use it

The common case is one command. In a checkout, `issuegap` scans the folder you are standing in:

```sh
issuegap
```

In a git checkout it also reads `origin` and `upstream`. If `origin` is a fork, it asks GitHub for the parent too, so you don't have to add an `upstream` remote by hand. It uses their issues only when the tree is clean and local HEAD matches the remote default branch; otherwise the report says why it skipped. That check came from a fork I had left for a week — checking it against today's issues would have been misleading. If GitHub rate-limits you, run `gh auth login` — issuegap reuses that token. You can still set `GITHUB_TOKEN` yourself if you would rather not use the CLI.

Give it a GitHub repo and it also checks issues and PRs, so you don't get told about something that was already reported:

```sh
issuegap brandynfisher/ToolReplay
```

A local folder works the same way:

```sh
issuegap ../ToolReplay
```

If you would rather skip the GitHub lookup, add `--no-github`:

```sh
issuegap brandynfisher/ToolReplay --no-github
```

If you know the checkout is old but still want the lookup, `--github` forces it:

```sh
issuegap --github
```

The old spelling still works, so scripts don't break:

```sh
issuegap scan owner/repo --github
```

JSON output is there if you want to feed something else:

```sh
issuegap owner/repo --format json --output report.json
```

You can limit which probes run. I use this when I want to check one specific thing:

```sh
issuegap owner/repo --only version-drift,entry-points
issuegap owner/repo --exclude mutable-defaults
```

You can also change how close an issue has to be before it counts as already reported:

```sh
issuegap owner/repo --match-threshold 0.7
```

The default is `0.5`. Close calls are kept as findings and listed under "Possible duplicates" instead of being hidden.

And when you have two reports, `diff` tells you what got fixed and what appeared:

```sh
issuegap diff before.json after.json
```

Exit codes: `0` means clean, `1` means it found something, `2` means the command itself went wrong. In CI you can narrow what counts as a failure with `--fail-on high`, so low-severity findings still show up in the report but do not stop the build.

## What it checks right now

There are eighteen probes. Most of them read the code and prove the problem by running it in memory — nothing is written to the target repo and no files are downloaded to disk. The newer ones also look at packaging and docs, because that is where a few annoying bugs like to hide.

| Probe | What it catches |
| --- | --- |
| `cli-error-contract` | bad input that escapes as a traceback instead of a clean usage error |
| `unauthenticated-fields` | extra fields in a sealed record that the digest never covers |
| `missing-chain-anchor` | a hash chain where deleting a record still says "chain: intact" |
| `pinned-head` | no way to check a head digest stored outside the file |
| `unhandled-os-error` | a directory or permission error that crashes the CLI |
| `index-continuity` | sealed records with gaps that transcript parsing would reject |
| `mutable-defaults` | a list or dict default shared between calls |
| `version-drift` | `pyproject.toml` and `__version__` disagreeing |
| `documented-commands` | README advertising a subcommand that does not exist |
| `unclosed-files` | `open()` with no `with` block |
| `http-timeouts` | a network call that can hang forever |
| `weak-hash` | MD5 or SHA-1 used for integrity |
| `entry-points` | console script pointing at a missing module or callable |
| `hardcoded-secrets` | a credential left in source code |
| `missing-encoding` | `open()` relying on the machine locale |
| `assert-statements` | runtime checks that vanish under `python -O` |
| `duplicate-dict-key` | a repeated literal key that silently drops a dict entry |
| `shell-command-injection` | caller data reaching a shell command built with `shell=True` |

Run `issuegap probes` to see the installed list.

A finding only shows up when the static check and the runtime check agree. That is deliberate. A single AST pattern is easy to misread; actually triggering the bad behaviour is much harder to argue with.

## A real run

Against `brandynfisher/ToolReplay` (45 stars, September 2026, issues disabled) the tool reports six problems. One of them: deleting a record from a sealed transcript and re-sealing the rest still verifies as intact. The repo promises tamper detection, so that one matters.

I wrote the problems up, then fixed them on a branch in my fork. Running issuegap against that branch now reports nothing. That round trip is the whole point of the project — find something, fix it, and check that the checker goes quiet.

The first run is below. It only had three probes at the time; four more came later, and the current report has six findings. I kept the screenshot because it is the run that started the whole thing.

![First issuegap run on ToolReplay](docs/screenshot.png)

The full output is in [`reports/toolreplay.md`](reports/toolreplay.md). Running `issuegap diff` between that report and one from the fixed branch says `Added 0; removed 6`, which is a nice way to end that story.

## How it works, briefly

1. Pull the Python files from GitHub, or read them from a local folder.
2. Execute the package from strings using `exec()` and a fake `open()`. This is why the target never gets modified.
3. Feed each probe deliberately awkward input and watch what happens.
4. Compare the results with issues and PRs. If someone already reported it, move it to the "Already reported" section instead of shouting about it again. Close calls go to "Possible duplicates" so you can judge them yourself.

> **Safety:** step 2 executes the scanned package's module-level code.
> Probes run in a child process by default (`--isolated`, with
> credential-shaped environment variables stripped and a timeout), but
> that is containment, not a sandbox: the child still runs with your
> permissions. Only scan repositories whose code you trust to execute
> on your machine (your own projects, reviewed forks). `--no-isolated`
> runs probes in the scanner process instead.

## What it does not do

It is not a general bug finder. It only knows the patterns someone taught it. Want it to catch something else? Add a probe under `src/issuegap/probes/` and register it in `registry.py`. That is the whole extension point.

It also scores titles and bodies separately when matching findings to issues, folds simple plurals, and ignores stop words. A long issue body no longer drowns out a short, exact title. It can still miss a report worded in a completely different way, so the suppressed and possible-duplicate lists are printed for a quick look.

## Tests

```sh
PYTHONPATH=src python -m unittest discover -s tests -v
```

The probe tests use a saved copy of ToolReplay's source, so they run offline. The same suite runs on Python 3.11 and 3.13 on Linux and Windows in GitHub Actions.

## License

MIT.

