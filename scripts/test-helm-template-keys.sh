#!/usr/bin/env bash
# Render the chart with Helm and inspect the manifests with Ruby's YAML parser.
set -euo pipefail
cd "$(dirname "$0")/.."

ruby -ryaml <<'RUBY'
def named(items, name)
  Array(items).select { |item| item.fetch("name") == name }
end

def check(server:, keys: false, templates: false)
  settings = []
  if server
    settings += %w[server.enabled=true server.auth.existingSecret=ravn-auth server.database.existingSecret=ravn-db]
  end
  settings << "server.templatesConfigMap=ravn-templates" if templates
  settings << "server.templateKeysConfigMap=ravn-template-keys" if keys
  command = %w[helm template ravn deploy/helm/ravn] + settings.flat_map { |s| ["--set", s] }
  manifest = IO.popen(command, &:read)
  abort "helm template failed" unless $?.success?
  workloads = YAML.load_stream(manifest).compact.select { |doc| doc.dig("spec", "template", "spec") }
  servers = workloads.select { |doc| doc["kind"] == "Deployment" && doc.dig("metadata", "name") == "ravn-server" }
  abort "unexpected server Deployment count" unless servers.size == (server ? 1 : 0)

  workloads.each do |workload|
    pod = workload.dig("spec", "template", "spec")
    server_pod = workload == servers.first
    if server_pod
      abort "expected one server container" unless named(pod.fetch("containers"), "server").one?
    end
    [["template-keys", "RAVN_TEMPLATE_KEYS_DIR", keys], ["templates", "RAVN_TEMPLATES_DIR", templates]].each do |name, env, enabled|
      path = "/etc/ravn/#{name}"
      volumes = named(pod["volumes"], name)
      if server_pod && enabled
        abort "expected one #{name} volume, found #{volumes.size}" unless volumes.one?
        source = volumes.first.fetch("configMap")
        abort "wrong #{name} ConfigMap" unless source.fetch("name") == "ravn-#{name}"
        abort "#{name} must project all entries" if source.key?("items")
        if name == "template-keys"
          abort "key ConfigMap must be required" unless source.fetch("optional", false) == false
          abort "key mode must be 0440" unless source.fetch("defaultMode") == 0440
          abort "expected fsGroup 65532" unless pod.dig("securityContext", "fsGroup") == 65532
        end
      else
        abort "unexpected #{name} volume" unless volumes.empty?
      end

      (pod.fetch("containers") + pod.fetch("initContainers", [])).each do |container|
        mounts = Array(container["volumeMounts"]).select { |m| m["name"] == name || m["mountPath"] == path }
        vars = named(container["env"], env)
        if server_pod && enabled && container["name"] == "server"
          abort "wrong #{name} directory mount" unless mounts == [{"name" => name, "mountPath" => path, "readOnly" => true}]
          abort "wrong #{env}" unless vars == [{"name" => env, "value" => path}]
        else
          abort "unexpected #{name} mount or #{env} in #{container['name']}" unless mounts.empty? && vars.empty?
        end
      end
    end
  end
  puts "PASS server=#{server} templates=#{templates} keys=#{keys}"
end

check(server: false)
check(server: true, templates: true)
check(server: true, templates: true, keys: true)
check(server: true, keys: true)
RUBY
