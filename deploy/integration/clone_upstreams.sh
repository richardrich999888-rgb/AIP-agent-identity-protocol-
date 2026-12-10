#!/usr/bin/env bash
# Clone every upstream used by the VANIAN Console plan at the commit reviewed on 9 Dec 2026.
# Upstream LICENSE and NOTICE files stay in place; list each project in THIRD_PARTY_NOTICES.md.
set -euo pipefail
# I0 checks source licences. Leave LFS objects for the reviewed model mirror.
export GIT_LFS_SKIP_SMUDGE=1
DEST="${1:-upstream}"
mkdir -p "$DEST"
clone() {
  local repo="$1" sha="$2" dir="$DEST/${1//\//__}"
  if [ -d "$dir/.git" ]; then
    python3 -I "$(dirname "$0")/check_lfs_checkout.py" "$dir"
  else
    git clone --no-checkout --filter=blob:none "https://github.com/$repo" "$dir"
  fi
  if ! git -C "$dir" rev-parse --verify --quiet "$sha^{commit}" >/dev/null; then
    git -C "$dir" fetch --filter=blob:none origin
  fi
  git -C "$dir" checkout --quiet --detach "$sha"
  echo "$repo @ $sha"
}
scoped() { python3 -I "$(dirname "$0")/scoped_checkout.py" "$DEST" "$1"; }
clone 0x4D31/galah 8f77b85e8927
clone AI4Bharat/IndicBERT 489044192598
clone AI4Bharat/IndicLID e4bfe42923c5
clone AI4Bharat/IndicTrans2 4f08e39cc6bf
clone AI4Bharat/IndicXlit 802803ee0afc
scoped Agent-Threat-Rule/agent-threat-rules
clone AgentOps-AI/tokencost e7f7c1928084
clone Atomburstofficial/geiger f8b8edbdbd18
clone Azure/PyRIT bec7cb5d6089
clone GoogleCloudPlatform/activation-model-scanner cd5afc001301
clone IBM/compliance-trestle a3d3537850e8
clone MarquezProject/marquez 180f37b22387
clone NVIDIA-NeMo/Guardrails 97ba4c163027
clone NVIDIA/OpenShell 2b9b535669d7
clone NVIDIA/garak ec9cdb0b9a69
clone Nova-Hunting/nova-framework b91d2119e487
clone OWASP/Agent-Security-Regression-Harness 970158c10b7e
clone OWASP/www-project-agent-memory-guard 8431f8dc4149
clone OpenLineage/OpenLineage fd044ede0258
clone StackOneHQ/defender 0641a1ca96a5
clone ThreatDefence/agentic-attack-detections 45971facd3aa
clone UKGovernmentBEIS/inspect_ai 521da184c8db
clone Vigil-SOC/vigil 877f00b79ccc
clone a2aproject/a2a-inspector febbdddc442d
# agentgateway: use the image digest pinned in deploy/gateway/compose.json (v1.8.1); source review commit below
clone agentgateway/agentgateway dffe42ab7be6
clone anthropic-experimental/sandbox-runtime 0bbebed0aa9a
clone anthropics/honeytokens 0d5f487b015e
clone apache/superset 1edcd9743f9d
clone cfgaudit/cfgaudit f76fd2f523a3
clone cisco-ai-defense/a2a-scanner 3d0ef5eeb941
clone cisco-ai-defense/aibom 93ea541da490
clone cisco-ai-defense/mcp-scanner d755830b5c1d
clone cisco-ai-defense/model-provenance-kit 751c96ad59ed
clone comet-ml/opik a9184e21cbfd
clone dfir-iris/iris-web 37c5521ac009
clone eunomia-bpf/agentsight 23cb283e4626
clone garagon/aguara f00279b72ca8
clone getprobo/probo 0c96122365d2
scoped harshgupta2125/Indpy
clone hiepler/euconform b4d02b76843c
clone isartor-ai/Isartor f830051d1804
clone keycloak/keycloak f8cddc3096b0
clone killbill/killbill e891cf3acf31
clone kubernetes-sigs/agent-sandbox e7b66b3f18ed
clone marras0914/cordon efec05496fa5
scoped meta-llama/PurpleLlama
scoped microsoft/agent-governance-toolkit
clone microsoft/presidio b8b8a41f943e
clone microsoft/wassette 8ad5d16147f4
clone mmaitre314/picklescan 5e7ab22cb5bc
clone n0tduck1e/theharbinger 375d25e17550
clone onecli/onecli bd105989a1bb
clone opencost/opencost c6e05d606db8
clone openmeterio/openmeter 159c48007a33
clone ory/keto f50b4892b31d
clone perplexityai/numbat ddca6969e42d
clone praetorian-inc/augustus 0089bff71879
clone privacyshield-ai/privacy-firewall c91bb1b7304e
clone protectai/llm-guard 168c1034ffdb
clone protectai/modelscan 61fcec9c2a37
clone rufat325/mcp-pin bfb70ebee498
clone sahiljagtap08/agentbudget 4a61a234c47f
clone straja-ai/straja 3c73eba0a114
clone sunblaze-ucb/progent 3e797539fbcd
clone tenuo-ai/tenuo c15cf5f1d4bc
clone traceloop/openllmetry b0535964dfd4
clone transparency-dev/tessera 2dcea566afef
clone urchade/GLiNER beb41b383926
clone zeek/zeek 00a265662dea
clone zistica/korveo a2482b0d112f
