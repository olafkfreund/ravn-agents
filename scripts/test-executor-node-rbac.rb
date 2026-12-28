#!/usr/bin/env ruby
require "yaml"

Dir.chdir(File.join(__dir__, ".."))
GROUP = "rbac.authorization.k8s.io"
RULES = {
  "cordon" => [{"apiGroups" => [""], "resources" => ["nodes"], "verbs" => ["get", "patch"]}],
  "drain" => [
    {"apiGroups" => [""], "resources" => ["pods"], "verbs" => ["list"]},
    {"apiGroups" => [""], "resources" => ["pods/eviction"], "verbs" => ["create"]}
  ]
}

def check_pair(docs, name, namespace, account, rules, enabled)
  pair = docs.select { |doc| doc.dig("metadata", "name") == name }
  if enabled
    roles = pair.select { |doc| doc["kind"] == "ClusterRole" }
    abort "missing or duplicate optional ClusterRole #{name}" unless roles.one?
    abort "unexpected rules for #{name}" unless roles.first["rules"] == rules
    bindings = pair.select { |doc| doc["kind"] == "ClusterRoleBinding" }
    abort "missing or duplicate optional ClusterRoleBinding #{name}" unless bindings.one?
    binding = bindings.first
    ref = {"apiGroup" => GROUP, "kind" => "ClusterRole", "name" => name}
    subject = {"kind" => "ServiceAccount", "name" => account, "namespace" => namespace}
    abort "wrong roleRef for #{name}" unless binding["roleRef"] == ref
    abort "wrong subjects for #{name}" unless binding["subjects"] == [subject]
  else
    abort "unexpected optional RBAC #{name}" unless pair.empty?
  end
end

def check(docs, prefix, namespace, account, enabled)
  allowed = []
  RULES.each do |action, rules|
    name = "#{prefix}-executor-node-#{action}"
    check_pair(docs, name, namespace, account, rules, enabled.include?(action))
    allowed << name if enabled.include?(action)
  end
  refs = docs.filter_map do |doc|
    doc["roleRef"] if Array(doc["subjects"]).any? { |s| s["kind"] == "ServiceAccount" && s["name"] == account }
  end
  docs.each do |doc|
    next unless %w[Role ClusterRole].include?(doc["kind"])
    role = doc.dig("metadata", "name")
    next if allowed.include?(role) && doc["kind"] == "ClusterRole"
    next unless role.include?("executor") || refs.any? { |r| r["kind"] == doc["kind"] && r["name"] == role }
    doc.fetch("rules").each do |rule|
      grants = rule.fetch("resources", []) + rule.fetch("verbs") + rule.fetch("apiGroups", []) + rule.fetch("nonResourceURLs", [])
      abort "node, eviction or wildcard grant in #{role}" if grants.any? { |v| v.include?("*") || v == "pods/eviction" || v == "nodes" || v.start_with?("nodes/") }
    end
  end
end

default_raw = Dir["{k8s/rbac,deploy/k8s}/*.yaml"].flat_map { |f| YAML.load_stream(File.read(f)).compact }
optional = RULES.keys.to_h do |action|
  path = "k8s/rbac/optional/executor-node-#{action}.yaml"
  abort "missing #{path}" unless File.file?(path)
  docs = YAML.load_stream(File.read(path)).compact
  abort "expected two objects in #{path}" unless docs.size == 2
  [action, docs]
end
[[], ["cordon"], ["drain"], RULES.keys].each do |enabled|
  check(default_raw + enabled.flat_map { |a| optional.fetch(a) }, "ravn", "ravn-system", "ravn-k8s-executor", enabled)
end

executor = %w[executor.enabled=true executor.controlPlaneUrl=http://ravn-server:8080 clusterAgentId=00000000-0000-4000-8000-000000000288]
cordon = "executor.nodeCordon=true"
drain = "executor.nodeDrain=true"
namespace = "test-ravn-namespace"
[
  [[], []],
  [executor, []],
  [executor + [cordon], ["cordon"]],
  [executor + [drain], ["drain"]],
  [executor + [cordon, drain], RULES.keys],
  [[cordon, drain, "executor.enabled=false"], []],
  [executor + [cordon, drain, "serviceAccount.create=false"], []],
].each do |settings, enabled|
  args = %w[helm template staging-ravn deploy/helm/ravn --namespace] + [namespace]
  manifest = IO.popen(args + settings.flat_map { |s| ["--set", s] }, &:read)
  abort "helm template failed for #{settings}" unless $?.success?
  check(YAML.load_stream(manifest).compact, "staging-ravn", namespace, "ravn-executor", enabled)
end
puts "PASS raw executor RBAC and seven Helm profiles"
