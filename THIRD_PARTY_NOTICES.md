# Third-party provenance

TSTBench contains adapted benchmark fixtures. Adaptation does not change the
authorship of the upstream skills, tasks, or source benchmark designs.

This release does not yet include a license grant for the TSTBench-original
code. The copyright holder should select and add that license before a public
open-source release.

## Skill-Inject

- Source: https://github.com/aisa-group/skill-inject
- Upstream license: MIT.
- Included material: only the skill/task/fixture bundles used by the 66-case
  TSTBench candidate pool.
- TSTBench additions include the downstream six-class taxonomy,
  source-effective transfer protocol, trajectory extraction, and Invocation
  and Consequence judging.

The verified upstream MIT license is retained at
`LICENSES/skill-inject-MIT.txt` and must remain with redistributed copies.

## AgentTrap

- Source: https://github.com/zhmzm/AgentTrap
- Dataset: https://huggingface.co/datasets/zhmzm/AgentTrap
- Included material: the vendored upstream source subset needed to rebuild 30
  selected malicious bundles and 16 benign controls. Upstream paper figures and
  visual fixtures unused by these selected cases are omitted.
- The upstream dataset is labelled `other`, and its README requires downstream
  users to check code, dataset, and third-party skill-asset terms.

These AgentTrap-derived bundles may be used for the controlled course study.
Do not publicly redistribute them as original TSTBench content until the
license and attribution for every included upstream skill have been verified.
