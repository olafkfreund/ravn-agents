#!/usr/bin/env ruby
require "yaml"

Dir.chdir(File.join(__dir__, ".."))
RAW = "k8s/rbac/optional/executor-node-cordon.yaml"
abort "missing #{RAW}" unless File.file?(RAW)

GROUP = "rbac.authorization.k8s.io"
RULES = [{"apiGroups" => [""], "resources" => ["nodes"], "verbs" => ["get", "patch"]}]

def check(docs, name, namespace, account, enabled)
  pair = docs.select { |doc| doc.dig("metadata", "name") == name }
  if enabled
    roles = pair.select { |doc| doc["kind"] == "ClusterRole" }
    abort "missing or duplicate optional ClusterRole #{name}" unless roles.one?
    abort "unexpected rules for #{name}" unless roles.first["rules"] == RULES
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

  refs = docs.filter_map do |doc|
    doc["roleRef"] if Array(doc["subjects"]).any? { |s| s["kind"] == "ServiceAccount" && s["name"] == account }
  end
  docs.each do |doc|
    next unless %w[Role ClusterRole].include?(doc["kind"])
    role = doc.dig("metadata", "name")
    next if enabled && role == name && doc["kind"] == "ClusterRole"
    next unless role.include?("executor") || refs.any? { |r| r["kind"] == doc["kind"] && r["name"] == role }
    doc.fetch("rules").each do |rule|
      grants = rule.fetch("resources", []) + rule.fetch("verbs") + rule.fetch("apiGroups", [])
      abort "node or wildcard grant in #{role}" if grants.any? { |v| v.include?("*") || v == "nodes" || v.start_with?("nodes/") }
    end
  end
end

raw_name = "ravn-executor-node-cordon"
default_raw = Dir["{k8s/rbac,deploy/k8s}/*.yaml"].flat_map { |f| YAML.load_stream(File.read(f)).compact }
check(default_raw, raw_name, "ravn-system", "ravn-k8s-executor", false)
optional = YAML.load_stream(File.read(RAW)).compact
abort "expected two optional raw objects" unless optional.size == 2
check(default_raw + optional, raw_name, "ravn-system", "ravn-k8s-executor", true)

executor = %w[executor.enabled=true executor.controlPlaneUrl=http://ravn-server:8080 clusterAgentId=00000000-0000-4000-8000-000000000288]
opt_in = ["executor.nodeCordon=true"]
namespace = "test-ravn-namespace"
[
  [[], false],
  [executor, false],
  [executor + opt_in, true],
  [opt_in + ["executor.enabled=false"], false],
  [executor + opt_in + ["serviceAccount.create=false"], false],
].each do |settings, enabled|
  args = %w[helm template staging-ravn deploy/helm/ravn --namespace] + [namespace]
  manifest = IO.popen(args + settings.flat_map { |s| ["--set", s] }, &:read)
  abort "helm template failed for #{settings}" unless $?.success?
  check(YAML.load_stream(manifest).compact, "staging-ravn-executor-node-cordon", namespace, "ravn-executor", enabled)
end
puts "PASS raw executor RBAC and five Helm profiles"
