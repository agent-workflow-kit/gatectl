# gatectl

Policy decisions (allow / deny / escalate) with first-class shadow mode.

## Status

Pre-1.0 (0.x): every command in this README is implemented. The interface is specified in [docs/interface.md](docs/interface.md), the decisions are in [docs/design.md](docs/design.md) and the staged implementation plan is in [docs/plan.md](docs/plan.md). 1.0 waits for runs only a human can do: the live agent-check tests (issue #27), the live suite against the real claude-session and a real model on Linux and WSL (#36), and the macOS checklist (#37). Agents and CI never run the live suite; see Development.

## Layer

L1 (primitive). Works fully standalone: a policy of script and rule checks needs nothing else. Agent checks need claude-session.

## What it does

A caller sends a JSON object describing a step (typically a hook payload) and names a policy. gatectl runs the policy's checks, returns `allow`, `deny` or `escalate` with a reason, and records the decision. A policy is a named, ordered list of checks of three kinds: **script** checks (a command that reads the input on stdin and answers with an exit code), **rule** checks (a small declarative test of input fields) and **agent** checks (a Claude session that applies written instructions and returns a decision with a confidence). Script and rule checks always run first, and an agent check can only tighten a decision.

Each policy is `off`, `shadow` or `enforced`, per repo or for all repos. New policies start in `shadow`: everything runs and is recorded, but `check` never blocks, and exit 0 means "do not block", never "authorize". Callers that use a gate to enable an automatic action must require `"enforced": true` and `"decision": "allow"` in the result. A `not_applicable` answer carries `"enforced": false` and never satisfies that rule. People or tools then record whether each decision was right (`outcome agree|disagree`), which builds per-policy, per-repo track records that recommend when enforcing is safe. A wrong `allow` on an enforced policy returns that repo to `shadow` automatically. Every decision is audited.

## Quick start

Every step below was run against a clean `HOME` and clean XDG directories; the output shown is what you should see.

1. Install (see Install below) and define one policy in `~/.config/gatectl/config.yaml`. Without a policy, `check` exits 2 (unknown policy):

   ```yaml
   policies:
     auto-merge:
       input:
         require: [repo, head_sha]
       checks:
         - {name: ci-green, type: rule, when: [{path: ci.state, op: ne, value: passing}], then: deny, else: allow}
   ```

2. Lint the config. Exit 0 and `valid` mean it parses. Without claude-session installed it also prints a `session_cmd_unresolved` warning; that is harmless until a policy has an agent check.

   ```text
   gatectl validate
   ```

3. Run a check. A new policy is in `shadow`: the result says `"shadow":true` and the exit code is 0 whatever the decision. This input has no `ci.state`, so the rule cannot be evaluated and the decision is `escalate` with reason `check_error`; add `"ci": {"state": "passing"}` to see `allow` with reason `all_passed`.

   ```text
   echo '{"repo": "github.com/org/repo", "head_sha": "0123abcd"}' | gatectl check auto-merge
   ```

4. Record whether the decision was right. Only a human's `agree` counts. At a terminal you are `human:<you>`; from a script or a non-TTY shell pass `--actor human:<name>`, otherwise the outcome is recorded as automatic and stays `pending`.

   ```text
   gatectl outcome <decision-id> agree --actor human:me
   ```

5. Read the track record. `stats` shows, per policy and repo, the decisions, the misses and `recommend`: `not_yet` until the upper bound on the unsafe-miss rate over distinct `allow` cases is at most `recommend.max_miss_rate` (default 0.05 at `recommend.confidence` 0.95, which takes 59 clean cases), then `enforce`. Once the scope is already enforced the advice is `keep` while the bound still holds, otherwise `reconsider`. It is advice only; gatectl never enforces by itself.

   ```text
   gatectl stats
   ```

6. When `stats` says `enforce`, a human turns enforcement on. Without a human actor this exits 20 (`refused`); in a script pass `--actor human:<name>`.

   ```text
   gatectl set auto-merge enforced --repo github.com/org/repo
   ```

Optional: `gatectl policies` lists policies, states and recommendations, `gatectl decisions --outcome pending` lists the decisions still waiting for a verdict, and `gatectl cron install --dry-run` shows the maintenance block (see Maintenance).

## Examples

[examples/](examples/) has three commented configs, each a policy in `shadow` with its `input` and revision key declared and the hook wiring in its header: [a rule-only gate](examples/rule-only.yaml), [a script plus rule gate](examples/script-and-rule.yaml) (with a harmless [example script](examples/check-scope.sh)) and [an agent-backed gate](examples/agent-backed.yaml). Copy a `policies:` block into your config and run `gatectl validate`; every value is a generic placeholder. The tests load and validate each one.

## Commands

```text
gatectl check <policy> [--input <file> | --input -] [--timeout <seconds>] [--repo <id>] [--no-cache] [--dry-run] [--actor A]
gatectl outcome <decision-id> agree|disagree [--signal S] [--reason-file F|-]
gatectl decisions [--since T] [--policy P] [--repo R] [--object-id X] [--outcome pending|agree|disagree] [--decision allow|deny|escalate] [--declared key=value] [--limit N]
gatectl browse [--since T] [--policy P] [--repo R] [--object-id X] [--outcome pending|agree|disagree] [--decision allow|deny|escalate] [--declared key=value] [--limit N]
gatectl show <decision-id>
gatectl stats [--policy P] [--repo R] [--since T]
gatectl set <policy> off|shadow|enforced [--repo ID] [--all] [--reason-file F]
gatectl policies [--repo ID]
gatectl validate [--probe]
gatectl export [--log] [--since T]
gatectl reconcile [--dry-run]
gatectl prune [--older-than D] [--dry-run]
gatectl cron install|uninstall [--dry-run]
gatectl --version
```

`check` prints one JSON object on stdout. Exit codes: 0 allow (or any result in `shadow` or `off`), 11 deny, 13 escalate, 12 operation failed (`validate --probe`), 20 refused, 21 ambiguous id, 1 internal error, 2 usage error. Exit 128+n means a handled signal stopped the command (SIGTERM 143, SIGINT 130, SIGHUP 129): `check` and `validate --probe` record no decision then, so a hook caller counts it as a veto. Setting `enforced` is a human action. `gatectl set <policy> off --all` is the kill switch. `set <policy> off|shadow --all` writes every stored scope, but its text output prints only the `*` scope line; `--json` lists every changed scope in `scopes_changed`. `shadow` and `off` disable veto gates, so watch `post-state-change`. The full rules are in [docs/interface.md](docs/interface.md#commands).

## Using it as a hook

A policy is wired as a `pre-` hook of another tool. Give the hook a timeout at least 30 s above `gatectl check`'s `--timeout`, so a slow check escalates instead of being killed and counted as a veto:

```yaml
hooks:
  pre-merge:
    - cmd: "gatectl check auto-merge --timeout 540"
      timeout: 600
```

A claude-session `pre-launch` hook that calls gatectl must set `exclude_kinds: [gate-check]`, or gatectl's own agent checks recurse until the hook times out; a `post-state-change` entry that notifies should exclude `gate-check` too.

### Wiring checklist

1. The caller's hook `timeout` must be at least 30 s above gatectl's `--timeout`: a check can end up to 28 s plus `defaults.record_reserve` (2 s by default) after its deadline when an agent run hangs (see Deadline, Bounds in the interface); the 30 s margin holds exactly for the default `record_reserve` of 2 s, so leave slack or add the difference for a larger one. The default hook timeout is 30 s and the default deadline is 60 s, so a hook wired without both is killed and counted as a veto even in shadow.
2. Set `exclude_kinds: [gate-check]` as above. A policy can also exclude the case itself: `applies_when: [{path: launch_kind, op: ne, value: gate-check}]` on a claude-session `pre-launch` policy. There is no negated glob; to exclude by label use a script check.
3. A jobsctl `pre-start` gate holds the job's slot while it runs.
4. The hook lists of forgectl, pr-comment, wtctl and termctl have no selectors, so a policy wired there sees every action of that hook point. Give the policy an `applies_when` that selects the actions it guards, so other actions answer `allow` with reason `not_applicable` and nothing is run or recorded. forgectl and pr-comment report an approving review as `action: review` with `event: approve`, and the separate `approve` command as `action: approve`, so a policy that gates approvals uses `applies_when: [{path: action, op: in, value: [review, approve]}]` and still sees every review. `event` is null for every action except a review, so a condition on it must start with `{path: event, op: ne, value: null}`, which is false when `event` is null and so skips the gate; without that guard it errors and counts as applicable. `applies_when` is a scoping filter, never a detector: test only fields the caller derives from a trusted source, never text an attacker writes (a `glob` on a command line is skipped by a payload that does not match), and a `not_applicable` answer never authorizes an automatic action.
5. jobsctl and termctl payloads carry no repo, so their decisions are scoped `*` and `input: {require: [repo]}` would escalate every call.
6. A gate wired as a hook files no outcomes. A human files `agree` (a tool that relays a human's own action passes `--actor human:<name>`); automation can file `disagree` (`--signal revert`, `--signal incident`), and its `agree` is recorded but never counts. A gate that only automation operates (auto-merge) therefore builds a record only when a human files outcomes, for example from `gatectl decisions --outcome pending --json` at a TTY.
7. `shadow` and `off` remove a veto: wire `post-state-change` to a notification. Before removing a policy from the config run `gatectl set <policy> shadow --all`: its rows outlive it, and re-adding the name resumes them (with a `definition_changed` warning if the definition differs). `validate` reports `orphan_state` for such a policy.
8. Trying a policy: every real `check` is recorded, so iterate with a scratch policy name that stays `off` or `shadow` and ignore its pending decisions (they never count); `check --dry-run` validates without running.
9. A syntax error in the shared part of the config or an invalid definition of the wired policy makes `check` exit 2, a veto for a hook caller even in shadow. Run `gatectl validate` before saving; `set <policy> off --all`, `outcome` and the read-only commands keep working while the file parses.
10. A policy called by a harness rule should put `object_type` and `object_id` in its input (and list volatile fields in `input.ignore`), so polling one object counts as one case.

### Hooks gatectl fires

gatectl fires `post-decision`, `post-outcome` and `post-state-change`, configured under `hooks:` (see [config.example.yaml](config.example.yaml)); each entry is `{cmd, timeout, async}` and receives a JSON payload on stdin. Wire `post-state-change` to a notification: an automatic drop to `shadow` after a miss is the event a human should hear about. Wire `post-outcome` to learn of a miss (`miss: unsafe`).

- `check` always runs its hooks detached, and exits without waiting for them. `outcome` and `set` await an `async: false` hook within its timeout.
- Bounds: at most 64 hooks per event, a payload of at most 256 KiB, and at most 16 hook supervisors running at once on the machine. `set <policy> <state> --all` fires one `post-state-change` per changed scope: with `async: true` hooks and more than 16 changed scopes, the events beyond the 16th are dropped (logged as `hook_skipped` with reason `busy`). With awaited hooks the command waits the summed timeouts once per changed scope.
- Hook output is discarded and a hook failure is never fatal. Read what happened with `gatectl export --log`: `hook_failed` (non-zero exit, timeout) and `hook_skipped` events.
- A hook receives gatectl's whole environment, secrets included, plus `GATECTL_HOOK`, `GATECTL_ID` and `GATECTL_OBJECT_TYPE`.
- gatectl must be an installed package of its Python interpreter (`uv tool install`, see Install). A hook supervisor that cannot start, as when gatectl runs from a source tree through `PYTHONPATH`, is silent: no hook runs and nothing is logged. To notice, wire a hook with a visible side effect on a scratch policy (for example `cmd: "date >> /tmp/gatectl-hook-test"`), file an outcome and check that the side effect happened; a missing side effect with no `hook_failed` or `hook_skipped` event in `gatectl export --log` means the supervisor did not start. Fix it by installing gatectl properly instead of running it from a source checkout.

### Binding an action to a decision

A decision id only references a recorded decision. A caller that must prove which revision a gate evaluated compares the declared field in `gatectl show <id> --json` with the revision it acts on; pr-comment's `--decision-id` guard is a presence check. List the revision key in the policy's `input.require` so it is a declared field. `input_sha256` is reproducible: see Input hash in the interface for the serializer and test vectors.

## Maintenance

`gatectl reconcile` frees stale agent slots and orphaned temp directories and sessions, and expires cache rows; `gatectl prune` deletes old decisions (only with `--older-than` or `retention.older_than`, and never decisions of the current policy definition) and expired cache rows. Both are safe to run at any time and take a lease, so a second run while one is active does nothing. `gatectl cron install` writes one block into your crontab between the lines `# gatectl managed` and `# gatectl managed end`; `gatectl cron uninstall` removes it, and `--dry-run` shows the lines without changing anything. The block is fixed, not configurable:

```text
PATH=<home>/.local/bin:/usr/local/bin:/usr/bin:/bin
XDG_STATE_HOME=<value>   (only when it was set to an absolute path when you ran install)
*/15 * * * * gatectl reconcile --quiet
17 3 * * * gatectl prune --quiet
```

`awkit cron install` writes the same block, so the two can run in any order. Cron needs `gatectl` on that `PATH` (`uv tool install` puts it in `~/.local/bin`). A crontab whose markers are malformed is refused (exit 12) and never repaired.

## Configuration

`~/.config/gatectl/config.yaml` plus `config.d/*.yaml`; see [config.example.yaml](config.example.yaml) for every key with its default. Policies are defined inline under `policies:`, with per-repo overrides under `repos.<id>.policies.<name>`. The runtime state of a policy lives in gatectl's state directory, not in the config.

## Dependencies

| Tool | Binding | Needed for | Install |
|---|---|---|---|
| claude-session | B (configurable command, `session_cmd`) | agent checks only | `uv tool install git+https://github.com/agent-workflow-kit/claude-session` |

Agent checks also need Claude Code and, because they run in claude-session's required sandbox, `bubblewrap` and `socat` on Linux and WSL2 (Seatbelt on macOS). Install claude-session with `UV_LINK_MODE=copy`. gatectl finds `claude-session` in `~/.local/bin`, `/usr/local/bin`, `/opt/homebrew/bin`, `/usr/bin` and `/bin`; a tool installed elsewhere needs an absolute `session_cmd`. `reconcile` is safe on an install without claude-session: it skips the session sweep. If an agent check cannot find `claude-session`, the decision is `escalate` with an install hint, never `allow`.

## Environment variables

These config keys can be set as `GATECTL_<KEY>`, nested keys joined with `__` (`GATECTL_DEFAULTS__TIMEOUT`): `defaults.timeout`, `defaults.script_timeout`, `defaults.record_reserve`, `agent.timeout`, `agent.cache_ttl`, `agent.max_parallel`, `agent.min_start_budget`, `retention.older_than`. Safety keys (`agent.sandbox`, `agent.permission_profile`, `agent.setting_sources`, `agent.env_allowlist`, `agent.threshold`, `agent.model`, `agent.input_max_bytes`, `agent.max_runs_per_hour`, `defaults.input_max_bytes`), lists and structured config cannot be set from the environment. gatectl reads no credentials.

## Install

```text
uv tool install git+https://github.com/agent-workflow-kit/gatectl
```

## Development

`make verify` runs lint, format check, type check, the full test suite, markdown lint and the schema check. The suite is large (about 8000 tests, many of them process tests) and has grown with each stage, so a full `make verify` takes several minutes (about 9 minutes with 8200 tests on a loaded machine); run a single file with `uv run pytest tests/<file>` while iterating and the full verify before a commit. `make live` runs the live suite against the real claude-session and a real model; it is billed, uses your login and is run only by a human with `make live GATECTL_LIVE=1` (see [design.md](docs/design.md#live-test-map)). It is never part of `make verify` or CI.

## Documentation

- [Interface](docs/interface.md) and [design](docs/design.md)
- [awkit architecture](../awkit-docs/architecture.md) ([published](https://github.com/agent-workflow-kit/awkit-docs/blob/main/architecture.md))
- [awkit design guide](../awkit-docs/design-guide.md) ([published](https://github.com/agent-workflow-kit/awkit-docs/blob/main/design-guide.md))

## License

MIT, see LICENSE.
