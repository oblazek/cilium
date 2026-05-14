# Seznam.cz maintainers

## Features
Each extra feature is supposed to be put into separate branch with a name `topic/<topic_name>-<cilium_minor_release>` to see clearly which cilium version it's based on. Examples:

```
topic/devices-priority-v1.16
topic/bgp-only-active-backends-v1.19
```

Each commit is required to contain `szn-envs` trailer to understand which env is the feature targeted for. Additionally trailers `upstream-pr: <number>`, `upstream-since: <cilium-minor-release>` are required when the change originates from or has been accepted upstream:

```
<commit msg>

upstream-pr: #40717
upstream-since: v1.19
szn-envs: k8s
```

in case of being a pure szn-only commit, e.g.:

```
<commit msg>

szn-envs: l4lb
```

Note: current envs are `labrador`, `openstack`, `k8s`, `l4lb` or `common` (feature needed by all of them like gitlab-ci)

## Releases
Release branches are those that start with `release/<minor>-<env>`, e.g. `release/v1.17-k8s`, `release/v1.17-labrador`.


### Minor
When preparing a new cilium minor release v1.17 -> v1.18 for specific env, it's necessary to go through all [branches](#features) ending with `-v1.17` and cherry-pick each of them, while including commits with labels `szn-envs: common` and `szn-envs: <env>` but skipping commits that contain `upstream-since: v1.18` as they are part of the target minor release.

1. Start by migrating each topic to new minor release, create branch, rebase onto new minor:
```
git checkout -b topic/<topic_name>-v1.18 topic/<topic_name>-v1.17
git rebase --onto v1.18.10 v1.17.16
```
Old branch is untouched, new branch is ready to be cherry-picked into release/v1.18-<env> (after solving the conflicts :))

2. Create the release branch and cherry-pick each feature:
```
git checkout -b release/v1.18-<env> v1.18.10
git cherry-pick v1.18.10..topic/<topic_name_1>-v1.18
git cherry-pick v1.18.10..topic/<topic_name_2>-v1.18
```
3. Finally tag the release:
Each release is supposed to be **tagged** by which env it's meant for, i.e. for k8s env:
```
git tag v1.18.10-<env>-szn1
git push <remote> v1.18.10-<env>-szn1
```
This forces build pipeline to be run.

Note: Release branches need to be rebased on each upstream patch release (v1.17.2 -> v1.17.3) and must be force-pushed as the branch history changes. Never use `git pull` on them — use `git fetch && git reset --hard <remote>/release/<minor>-<env>` instead.

### Patch
When doing a patch release for `k8s` env (v1.17.2-k8s-szn1 -> v1.17.3-k8s-szn1), only rebase + tag should be needed as the v1.17.2 contains the same commits as v1.17.3.
```
git checkout release/v1.17-k8s
git rebase origin/v1.17.3 # cilium upstream remote is meant by the "origin"
git tag v1.17.3-k8s-szn1
git push <remote> v1.17.3-k8s-szn1
```
