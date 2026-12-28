#!/usr/bin/env bash
# Optional argument: save the enabled manifest for the Helm CI schema check.
set -euo pipefail
cd "$(dirname "$0")/.."
ruby -ryaml -ropen3 - "$@" <<'RUBY'
def render(values, release: "check", ns: "ravn-system", error: nil, save: nil)
  yaml, err, status = Open3.capture3("helm", "template", release, "deploy/helm/ravn",
    "-n", ns, "-f", "-", stdin_data: YAML.dump(values).delete_prefix("--- "))
  if error
    raise "expected rejection for #{error}: #{err}" unless !status.success? && err.include?(error)
    return
  end
  raise err unless status.success?
  File.write(save, yaml) if save
  YAML.load_stream(yaml).compact
end

def equal(actual, expected)
  raise "expected #{expected.inspect}, got #{actual.inspect}" unless actual == expected
end

def scope(namespace, app)
  {"namespaceSelector"=>{"matchLabels"=>{"kubernetes.io/metadata.name"=>namespace}},
   "podSelector"=>{"matchLabels"=>{"app"=>app}}}
end

def cidr(ip)
  {"ipBlock"=>{"cidr"=>ip}}
end

def port(n, proto="TCP")
  {"port"=>n, "protocol"=>proto}
end

def rule(peer, n)
  {"to"=>[peer], "ports"=>[port(n)]}
end

FULL = {"portal"=>{"enabled"=>true}, "server"=>{"enabled"=>true,
  "auth"=>{"existingSecret"=>"auth"}, "database"=>{"existingSecret"=>"db"}}}
ING = {"enabled"=>true, "ingressClassName"=>"traefik", "tls"=>{"secretName"=>"portal-tls"},
  "hosts"=>%w[portal.example.test second.example.test]}
CONTROLLERS = [scope("edge", "traefik"), scope("edge", "alternate")]
AGENTS = [scope("remote", "agent"), scope("other", "publisher")]
SCRAPER = scope("monitoring", "prometheus")
DNS = scope("resolver", "cache")
API = [rule(cidr("10.43.0.1/32"), 443), rule(cidr("192.0.2.1/32"), 6443)]
DB = rule(scope("data", "postgres"), 15432)
NOTIFICATIONS = [rule(cidr("192.0.2.2/32"),443), rule(cidr("192.0.2.3/32"),443),
  rule(cidr("192.0.2.4/32"),587)]
BROKER = rule(scope("bus", "nats"), 4222)
EXTERNAL = rule(cidr("198.51.100.1/32"), 443)
POL = {"enabled"=>true, "ingressControllerPeers"=>CONTROLLERS, "extraAgentPeers"=>AGENTS,
  "prometheusPeers"=>[SCRAPER], "dnsPeers"=>[DNS], "kubeApiEgress"=>API,
  "postgresEgress"=>[DB], "serverExtraEgress"=>NOTIFICATIONS}
LOCAL = "http://ravn-server:8080"
EXEC = {"executor"=>{"enabled"=>true,"controlPlaneUrl"=>LOCAL},
  "clusterAgentId"=>"00000000-0000-4000-8000-000000000271"}
STACK = FULL.merge(EXEC, "ingress"=>ING, "networkPolicy"=>POL)
COMPONENT = "app.kubernetes.io/component"

def ingress(docs, api, ns="ravn-system")
  hits = docs.select { |d| d["kind"] == "Ingress" }
  equal(hits.size, api ? 1 : 0)
  return unless api
  doc = hits.first
  equal(doc["apiVersion"], "networking.k8s.io/v1")
  equal(doc["metadata"]["namespace"], ns)
  equal(doc["metadata"].fetch("annotations", {}), {})
  paths = {"/api"=>api, "/"=>"ravn-portal"}.map do |path, service|
    {"path"=>path, "pathType"=>"Prefix", "backend"=>{"service"=>{"name"=>service, "port"=>{"name"=>"http"}}}}
  end
  equal(doc["spec"], {"ingressClassName"=>"traefik", "tls"=>[{"hosts"=>ING["hosts"],"secretName"=>"portal-tls"}],
    "rules"=>ING["hosts"].map { |host| {"host"=>host, "http"=>{"paths"=>paths}} }})
end

# Compare complete policy specs, normalizing rule and peer order only.
def sorted(rules, key)
  rules.map { |r| r.merge(key=>r.fetch(key).sort_by(&:to_s)) }.sort_by { |r| r.fetch(key).to_s }
end

def policies(docs, clients:, api:, server: true, portal: true, direct: true,
             extras: {}, release: "check", ns: "ravn-system", dns: DNS, incoming: AGENTS+[SCRAPER],
             controllers: CONTROLLERS, server_extras: NOTIFICATIONS)
  labels = {"app.kubernetes.io/name"=>"ravn", "app.kubernetes.io/instance"=>release}
  peer = ->(c) { {"podSelector"=>{"matchLabels"=>labels.merge(COMPONENT=>c)}} }
  policies = docs.select { |d| d["kind"] == "NetworkPolicy" }
  specs = policies.to_h do |d|
    equal(d["apiVersion"], "networking.k8s.io/v1")
    equal(d["metadata"]["namespace"], ns)
    [d["metadata"]["name"].delete_prefix("#{release}-ravn-"), d["spec"].dup]
  end
  equal(specs.size, policies.size)
  equal(specs.delete("deny"), {"podSelector"=>{"matchLabels"=>labels}, "policyTypes"=>%w[Ingress Egress],
    "ingress"=>[], "egress"=>[]})
  if dns
    equal(specs.delete("dns"), {"podSelector"=>{"matchLabels"=>labels}, "policyTypes"=>["Egress"],
      "egress"=>[{"to"=>[dns], "ports"=>[port(53,"UDP"),port(53)]}]})
  end
  components = (clients + api + extras.keys + (server ? ["server"] : []) + (portal ? ["portal"] : [])).uniq
  components.each do |component|
    to = extras.fetch(component, []).dup
    to += API if api.include?(component)
    to << rule(peer.call("server"), 8080) if clients.include?(component)
    from = []
    from += controllers if component == "portal"
    if component == "server"
      to += [DB] + server_extras
      from += incoming + clients.map(&peer)
      from += controllers if direct
    end
    next if from.empty? && to.empty?
    actual = specs.delete(component)
    equal(actual.delete("podSelector"), peer.call(component)["podSelector"])
    equal(actual.delete("policyTypes").sort, [(from.any? && "Ingress"),(to.any? && "Egress")].select(&:itself).sort)
    if from.any?
      equal(sorted(actual.delete("ingress"), "from"), sorted([{"from"=>from,"ports"=>[port(8080)]}], "from"))
    end
    equal(sorted(actual.delete("egress"), "to"), sorted(to, "to")) if to.any?
    equal(actual, {})
  end
  equal(specs, {})
end

[{}, FULL].each do |values|
  equal(render(values).count { |d| %w[Ingress NetworkPolicy].include?(d["kind"]) }, 0)
end
docs = render(FULL.merge("ingress"=>ING))
ingress(docs, "ravn-server")
equal(docs.count { |d| d["kind"] == "NetworkPolicy" }, 0)

clients = %w[controller node-agent portal executor]
api = %w[controller node-agent executor server]
docs = render(STACK, save: ARGV.first)
ingress(docs, "ravn-server")
policies(docs, clients: clients, api: api)
docs = render(STACK.merge("ingress"=>{"enabled"=>false}))
ingress(docs, nil)
policies(docs, clients: clients, api: api, direct: false)

ns = "alternate"
docs = render(STACK.merge("executor"=>EXEC["executor"].merge("controlPlaneUrl"=>"http://ravn-server.#{ns}.svc:8080")), release: "second", ns: ns)
ingress(docs, "ravn-server", ns)
policies(docs, clients: clients, api: api, release: "second", ns: ns)

%w[controller node-agent executor portal server].each do |off|
  key = off == "node-agent" ? "nodeAgent" : off
  vals = STACK.merge(key=>{"enabled"=>false})
  vals["ingress"] = {"enabled"=>false} if off == "portal"
  if off == "server"
    extras = (clients - ["executor"]).to_h { |c| [c,[EXTERNAL]] }
    extras["executor"] = [EXTERNAL]
    vals.merge!("portal"=>{"enabled"=>true,"upstream"=>"https://external.example.test"},
      "executor"=>{"enabled"=>true,"controlPlaneUrl"=>"https://external.example.test"},
      "networkPolicy"=>POL.merge("portalExtraEgress"=>[EXTERNAL],"nodeAgentExtraEgress"=>[EXTERNAL],
        "controllerExtraEgress"=>[EXTERNAL],"executorExtraEgress"=>[EXTERNAL]))
    docs = render(vals)
    ingress(docs, "ravn-portal")
    policies(docs, clients: [], api: api-[off], server: false, extras: extras)
  else
    policies(render(vals), clients: clients-[off], api: api-[off], portal: off!="portal", direct: off!="portal")
  end
end

docs = render(STACK.merge("executor"=>{"enabled"=>true,"controlPlaneUrl"=>"https://external.example.test"},
  "networkPolicy"=>POL.merge("executorExtraEgress"=>[EXTERNAL])))
policies(docs, clients: clients-["executor"], api: api, extras: {"executor"=>[EXTERNAL]})
proxy = STACK.merge("portal"=>{"enabled"=>true, "upstream"=>"https://external.example.test"},
  "networkPolicy"=>POL.merge("portalExtraEgress"=>[EXTERNAL]))
docs = render(proxy)
ingress(docs, "ravn-portal")
policies(docs, clients: clients-["portal"], api: api, extras: {"portal"=>[EXTERNAL]}, direct: false)

nats = STACK.merge("nats"=>{"enabled"=>false, "url"=>"nats://bus:4222"})
render(nats.merge("networkPolicy"=>POL.merge("serverExtraEgress"=>[])), error: "serverExtraEgress")
docs = render(nats.merge("networkPolicy"=>POL.merge("serverExtraEgress"=>[BROKER])))
policies(docs, clients: clients, api: api, server_extras: [BROKER])
docs = render(STACK.merge("controller"=>{"extraEnv"=>[{"name"=>"RAVN_INGEST_URL","value"=>""},
  {"name"=>"NATS_URL","value"=>"nats://bus:4222"}]}, "networkPolicy"=>POL.merge("controllerExtraEgress"=>[BROKER])))
policies(docs, clients: clients-["controller"], api: api, extras: {"controller"=>[BROKER]})

default_dns = {"namespaceSelector"=>{"matchLabels"=>{"kubernetes.io/metadata.name"=>"kube-system"}},
  "podSelector"=>{"matchLabels"=>{"k8s-app"=>"kube-dns"}}}
docs = render({"networkPolicy"=>{"enabled"=>true,"kubeApiEgress"=>API,
  "controllerExtraEgress"=>[EXTERNAL], "nodeAgentExtraEgress"=>[EXTERNAL]}})
policies(docs, clients: [], api: %w[controller node-agent], server: false, portal: false,
  extras: {"controller"=>[EXTERNAL], "node-agent"=>[EXTERNAL]}, dns: default_dns)
docs = render(FULL.merge("controller"=>{"enabled"=>false}, "nodeAgent"=>{"enabled"=>false},
  "networkPolicy"=>{"enabled"=>true,"postgresEgress"=>[DB],"dnsPeers"=>[]}))
policies(docs, clients: ["portal"], api: [], direct: false, dns: nil, controllers: [], incoming: [], server_extras: [])

# Each rejection changes one input in a known-good fixture.
render(STACK.merge("portal"=>{"enabled"=>false}), error: "portal.enabled")
[["ingressClassName",""],["tls",{"secretName"=>""}],["hosts",[]],["hosts","example.test"],
 ["hosts",[""]],["hosts",["*.test"]],["hosts",["https://example.test"]],["hosts",["127.0.0.1"]]].each do |k,v|
  render(STACK.merge("ingress"=>ING.merge(k=>v)), error: "ingress.")
end
%w[kubeApiEgress postgresEgress ingressControllerPeers].each do |k|
  render(STACK.merge("networkPolicy"=>POL.merge(k=>[])), error: k)
end
render(STACK.merge("executor"=>{"enabled"=>true,"controlPlaneUrl"=>"https://remote"}), error: "executorExtraEgress")
bad_peers = [{}, {"podSelector"=>{}}, {"namespaceSelector"=>{}}, {"podSelector"=>{}, "namespaceSelector"=>{}},
  cidr("0.0.0.0/0"), cidr("::/0")]
bad_peers.each do |bad|
  render(STACK.merge("networkPolicy"=>POL.merge("prometheusPeers"=>[bad])), error: "prometheusPeers")
  render(STACK.merge("networkPolicy"=>POL.merge("postgresEgress"=>[rule(bad,5432)])), error: "postgresEgress")
end
[{"podSelector"=>{},"namespaceSelector"=>SCRAPER["namespaceSelector"]},
 {"namespaceSelector"=>{},"podSelector"=>SCRAPER["podSelector"]}].each do |peer|
  render(STACK.merge("networkPolicy"=>POL.merge("prometheusPeers"=>[peer])))
end
[DB.reject { |k| k=="to" }, DB.merge("to"=>[]), DB.reject { |k| k=="ports" }, DB.merge("ports"=>[]),
 *[{"port"=>5432},{"protocol"=>"TCP"},port("postgres"),port("5432")].map { |p| DB.merge("ports"=>[p]) }].each do |bad|
  render(STACK.merge("networkPolicy"=>POL.merge("postgresEgress"=>[bad])), error: "postgresEgress")
end
puts "PASS Helm networking routes, policy matrix and rejected values"
RUBY
