// Run only against the disposable Keenetic started by router-emulator.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { Resolver } from "node:dns/promises";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

const require = createRequire(new URL("../../src/frontend/package.json", import.meta.url));
const { chromium, expect } = require("@playwright/test");
const [baseline, candidate] = process.argv.slice(2);
const { SSH_PORT, SSH_KEY, CHROME_PATH, API_PORT = "8081", DNS_PORT = "8053" } = process.env;
const { KN_MODEL, KN_TARGET } = process.env;
const feedPort = process.env.ENTWARE_FEED_PORT;
const feedConfig = "/opt/tmp/mt-ci-opkg.conf";
const opkg = feedPort ? `opkg -f ${feedConfig}` : "opkg";
assert(baseline && candidate && SSH_KEY && SSH_PORT && CHROME_PATH && KN_MODEL && KN_TARGET);
const origin = `http://127.0.0.1:${API_PORT}`;
const config = "/opt/var/lib/magitrickle/config.yaml";
const init = "/opt/etc/init.d/S99magitrickle";
const hook = "/opt/etc/ndm/netfilter.d/100-magitrickle";
const id = "c1c0ffee";
const domain = "ci.mt-c.test";
const address = "198.51.100.42";
const temp = mkdtempSync(join(tmpdir(), "mt-keenetic-"));

function ssh(command, input) {
  return execFileSync("ssh", [
    "-F", "/dev/null", "-p", SSH_PORT, "-i", SSH_KEY, "-o", "IdentitiesOnly=yes",
    "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-o", "StrictHostKeyChecking=accept-new",
    "-o", `UserKnownHostsFile=${temp}/hosts`, "-o", "LogLevel=ERROR", "root@127.0.0.1",
    `set -eu; export PATH=/opt/sbin:/opt/bin:/usr/sbin:/usr/bin:/sbin:/bin; ${command}`,
  ], { input, encoding: "utf8", stdio: "pipe", timeout: 240_000 }).trim();
}

async function api(path, method = "GET", data) {
  const response = await fetch(`${origin}/api/v1${path}`, {
    method, body: JSON.stringify(data), headers: { "Content-Type": "application/json" },
    signal: AbortSignal.timeout(15_000),
  });
  const result = await response.text();
  assert(response.ok, `${method} ${path} returned ${response.status} ${result}`);
  if (result) return JSON.parse(result);
}

async function eventually(label, check) {
  const deadline = Date.now() + 90_000;
  for (;;) {
    try {
      await check();
      console.log("PASS", label);
      return;
    } catch (error) {
      if (Date.now() >= deadline) throw new Error(label, { cause: error });
      await delay(1000);
    }
  }
}

function prepare() {
  assert(ssh("ndmc -c 'show version'").includes(KN_MODEL));
  assert(ssh("opkg print-architecture").split("\n").some(line => line.startsWith(`arch ${KN_TARGET} `)));
  // The runner's loopback is 10.0.2.2 on the QEMU user-mode WAN.
  // Redirect only the two Entware feeds in a private copy of the configuration.
  if (feedPort) {
    assert(/^[1-9]\d{0,4}$/.test(feedPort) && Number(feedPort) <= 65535);
    const original = ssh("cat /opt/etc/opkg.conf");
    const local = original.replace(/^([ \t]*src\/gz[ \t]+\S+[ \t]+)https?:\/\/bin\.entware\.net\//gm,
      `$1http://10.0.2.2:${feedPort}/`);
    assert.notEqual(local, original, "missing Entware feeds");
    ssh(`mkdir -p /opt/tmp && cat > ${feedConfig}`, local + "\n");
  }
  ssh(`
    test ! -e /opt/bin/magitrickled
    date -u -s '${new Date().toISOString().slice(0, 19).replace("T", " ")}' >/dev/null || true
    mkdir -p /opt/tmp
    retry() {
      n=0
      until "$@"; do
        n=$((n+1))
        [ "$n" -lt 10 ] || return 1
        sleep 3
      done
    }
    retry ${opkg} update
    retry ${opkg} install ip-full ipset iptables socat ca-bundle
  `);
  console.log("PASS", KN_MODEL, KN_TARGET, "and Entware dependencies");
}

function install(file) {
  const data = readFileSync(file);
  const digest = createHash("sha256").update(data).digest("hex");
  ssh(`cat > /opt/tmp/mt-ci.ipk
    echo '${digest}  /opt/tmp/mt-ci.ipk' | sha256sum -c -
    ${opkg} install /opt/tmp/mt-ci.ipk </dev/null
    opkg status mt-c | grep -q '^Status: install .* installed$'
    for event in netfilter ifcreated ifdestroyed iflayerchanged ifstatechanged neighbour; do
      test -x /opt/etc/ndm/$event.d/100-magitrickle
    done`, data);
  const pid = ssh("pidof magitrickled");
  assert.match(pid, /^\d+$/);
  const [disk, running] = ssh(`sha256sum /opt/bin/magitrickled /proc/${pid}/exe`)
    .split("\n").map(line => line.split(" ")[0]);
  assert.equal(running, disk);
  console.log("Running", ssh("opkg status mt-c | grep '^Version:'"), "PID", pid);
  return pid;
}

const groups = async () => (await api("/groups?with_rules=true")).groups;

async function upgrade() {
  const old = install(baseline);
  await eventually("release API", groups);
  await api("/groups", "POST", {
    id, name: "Entware", enable: true, interface: "blackhole", priority: 321,
    rules: [
      { type: "domain", name: "Old format", rule: domain, enable: true },
      { type: "subnet", rule: "192.0.2.0/28", enable: true },
    ],
  });
  await api("/system/config/save", "POST");
  const saved = await groups();
  const index = saved.findIndex(group => group.id === id);
  assert.equal(saved[index].rules[0].name, "Old format");
  const checksum = ssh(`sha256sum ${config}`);
  const pid = install(candidate);
  assert.notEqual(pid, old);
  assert.equal(ssh(`sha256sum ${config}`), checksum);
  await eventually("opkg upgrade preserved groups and rule IDs", async () => {
    const status = await api("/system/update");
    assert.equal(basename(candidate),
      `mt-c_${status.installed_version}-${status.installed_revision}_${status.asset_suffix}`);
    assert.deepEqual(await groups(), saved);
  });
  return { pid, index, saved };
}

// Check kernel state as well as the asynchronous RCI status. Each jump must exist exactly once.
async function routing(pid, mode) {
  const { settings, runtime } = await api("/keenetic/policy");
  assert.equal(settings.enabled, !!mode);
  assert.equal(runtime.state, mode ? "ready" : "disabled");
  if (mode) {
    assert.equal(settings.policy_id, "Policy0");
    assert.equal(settings.mode, mode);
  }
  const state = ssh(`
    test "$(pidof magitrickled)" = ${pid}
    ipset -q test mt_${id}_4 192.0.2.1
    for family in 4 6; do
      echo "IPv$family"
      ip -$family rule
      ip -$family route show table 1298229097
      if [ "$family" = 4 ]; then iptables-save; else ip6tables-save; fi
    done`);
  for (const family of [4, 6]) {
    const section = state.split(`IPv${family}\n`)[1].split("\nIPv")[0];
    assert.match(section, /fwmark 0x4d616769 lookup 1298229097\b/);
    assert.match(section, /^blackhole default/m);
    const rules = section.split("\n").filter(line => line.startsWith("-A ") && line.includes("MT_"));
    function once(prefix) {
      const found = rules.filter(rule => rule.startsWith(prefix));
      assert.equal(found.length, 1, `IPv${family} expected one ${prefix}, got ${found.length}\n${rules.join("\n")}`);
      return found[0];
    }
    once("-A PREROUTING -j MT_DNSOR");
    once("-A POSTROUTING -j MT_EGRESS");
    once(`-A MT_EGRESS -m set --match-set mt_${id}_${family} dst -g MT_${id}`);
    once(`-A FORWARD -j MT_${id}`);
    once(`-A POSTROUTING -j MT_${id}`);
    once(`-A ${mode ? "MT_POLICY_RULES" : "PREROUTING"} -j MT_${id}`);
    for (const target of ["MARK", "CONNMARK"]) {
      once(`-A MT_${id} -m set --match-set mt_${id}_${family} dst -j ${target} `);
    }
    for (const proto of ["tcp", "udp"]) {
      once(`-A POSTROUTING -p ${proto} -m multiport --ports 53 -j MT_DNSOR`);
      assert(rules.some(line => line.startsWith("-A MT_DNSOR ") &&
        line.includes(`-p ${proto} `) && line.includes("--dport 53 -j DNAT --to-destination :3553")));
    }
    if (mode) {
      once("-A PREROUTING -j MT_POLICY");
      once("-A MT_POLICY -j MT_POLICY_RULES");
      const guard = once("-A MT_POLICY -m mark ");
      assert.equal(guard.includes("! --mark"), mode === "include");
      const mark = guard.match(/--mark (0x[\da-f]+)\//)?.[1];
      assert(mark && section.includes(`fwmark ${mark} lookup `), guard);
      assert.equal(once("-A MT_DNSOR -m mark "), guard.replace("MT_POLICY", "MT_DNSOR"));
    } else {
      assert(!rules.some(rule => rule.includes("MT_POLICY") || rule.startsWith("-A MT_DNSOR -m mark ")));
    }
  }
}

async function policy(pid, mode) {
  await api("/keenetic/policy", "PUT", { enabled: !!mode, mode: mode || "include", policy_id: "Policy0" });
  await eventually(`policy ${mode || "off"}`, () => routing(pid, mode));
}

async function recover(pid, mode, event) {
  // Emulate periodic cleanup of mt-c's own rules only. Let the firmware deliver the event.
  ssh(`
    iptables -t nat -D PREROUTING -j MT_DNSOR
    iptables -t mangle -F MT_${id}
    ip6tables -t filter -D FORWARD -j MT_${id}
    if iptables -t nat -C PREROUTING -j MT_DNSOR 2>/dev/null; then exit 1; fi
    if ip6tables -t filter -C FORWARD -j MT_${id} 2>/dev/null; then exit 1; fi
    ${event}`);
  await eventually(`NDM recovery (${mode || "off"})`, () => routing(pid, mode));
}

async function webui(pid, index) {
  const browser = await chromium.launch({ executablePath: CHROME_PATH });
  try {
    const page = await browser.newPage({ locale: "en-US", viewport: { width: 1440, height: 900 } });
    const errors = new Map();
    page.on("pageerror", error => errors.set(error, error.message));
    page.on("response", res => {
      if (res.url().startsWith(origin + "/") && res.status() >= 500) errors.set(res, `${res.status()} ${res.url()}`);
    });
    const tab = name => page.getByRole("tab", { name, exact: true }).click();
    const name = page.locator("input.group-name").nth(index);
    const check = expect.configure({ timeout: 30_000 });
    async function loadGroups(initial = false) {
      const load = first => Promise.all([
        page.waitForResponse(`${origin}/api/v1/keenetic/policies`),
        first ? page.goto(origin) : page.reload(),
      ]);
      let [list] = await load(initial);
      // Slow NDM refreshes can outlast the RCI timeout. Check that the existing
      // policy survived, then follow the WebUI's reload instruction once.
      if (list.status() === 502 && (await list.json()).code === "KEENETIC_RCI_UNAVAILABLE") {
        console.warn("RCI temporarily unavailable, checking policy before reload");
        await routing(pid, "exclude");
        errors.delete(list);
        [list] = await load(false);
      }
      assert.equal(list.status(), 200, "Keenetic policy discovery in WebUI");
    }
    await loadGroups(true);
    await check(name).toHaveValue("Entware");
    await name.fill("Entware CI");
    await page.locator("#save-changes").click();
    // A pending save also disables the button. Reload only once the edit is saved.
    await check(page.locator('#save-changes[aria-busy="false"]')).toBeDisabled();
    await loadGroups();
    await check(name).toHaveValue("Entware CI");
    await tab("Settings");
    await tab("Keenetic");
    const panel = page.locator(".policy-settings");
    await check(panel.locator('[aria-label="Router policy"][data-select-trigger]')).toContainText("EntwareTest");
    await panel.getByRole("switch", { name: "Use policy based filter" }).click();
    await page.locator("#save-settings").click();
    await eventually("policy disabled from WebUI", () => routing(pid, null));

    await tab("DNS queries");
    await page.getByRole("button", { name: "Start recording" }).click();
    await page.getByRole("dialog", { name: "Enable DNS recording?" })
      .getByRole("button", { name: "Start recording" }).click();
    await check(page.getByRole("button", { name: "Stop recording" })).toBeVisible();
    const resolver = new Resolver({ timeout: 4000, tries: 3 });
    resolver.setServers([`127.0.0.1:${DNS_PORT}`]);
    assert.deepEqual(await resolver.resolve4(domain), [address]);
    const match = page.locator(".dns-query-log .entry").filter({ hasText: domain }).locator("button.match").first();
    await check(match).toHaveText("Entware CI");
    await match.click();
    const group = page.locator(".groups-page .group-wrapper").nth(index);
    await check(group.locator(".rule .pattern input").first()).toHaveValue(domain);
    ssh(`ipset -q test mt_${id}_4 ${address}`);
    assert.deepEqual([...errors.values()], []);
    console.log("PASS Chromium save, LAN DNS, journal and matched rule");
  } finally {
    await browser.close();
  }
}

function stopped() {
  const state = ssh(`
    test ! -S /opt/var/run/magitrickle.sock
    if pidof magitrickled; then exit 1; fi
    iptables-save
    ip6tables-save
    ipset list -n
    ip -4 rule
    ip -6 rule
  `);
  assert.doesNotMatch(state, /MT_|^mt_|fwmark 0x4d616769\b/m);
}

async function main() {
  prepare();
  const { pid, index, saved } = await upgrade();
  ssh(`
    ndmc -c 'ip host ${domain} ${address}'
    ndmc -c 'ip policy Policy0'
    ndmc -c 'ip policy Policy0 description EntwareTest'
    ndmc -c 'ip policy Policy0 permit global ISP'
  `);
  await eventually("RCI discovers Policy0", async () => {
    const { policies } = await api("/keenetic/policies");
    assert(policies.some(p => p.id === "Policy0" && p.name === "EntwareTest" && p.available));
  });
  await policy(pid, "include");
  await recover(pid, "include", `ndmc -c 'ip policy Policy1'
    ndmc -c 'ip policy Policy1 permit global ISP'`);
  await policy(pid, "exclude");
  await recover(pid, "exclude", "ndmc -c 'no ip policy Policy1'");
  await webui(pid, index);
  saved[index].name = "Entware CI";
  await recover(pid, null, `
    for table in filter mangle nat; do
      type=iptables table=$table ${hook}
      type=ip6tables table=$table ${hook}
    done`);
  ssh(`ipset -q test mt_${id}_4 ${address}`);

  ssh(`${init} stop; type=iptables table=nat ${hook}`);
  await eventually("service stays stopped after NDM hook", stopped);
  ssh(`${init} start`);
  const restarted = ssh("pidof magitrickled");
  assert.match(restarted, /^\d+$/);
  assert.notEqual(restarted, pid);
  await eventually("cold start with saved WebUI changes", async () => {
    await routing(restarted, null);
    assert.deepEqual(await groups(), saved);
  });
  const checksum = ssh(`sha256sum ${config}`);
  ssh(`opkg remove mt-c </dev/null; test ! -e ${hook}; test ! -e /opt/bin/magitrickled`);
  assert.equal(ssh(`sha256sum ${config}`), checksum);
  await eventually("opkg remove cleaned up daemon and firewall", stopped);
}

try {
  await main();
} finally {
  rmSync(temp, { recursive: true, force: true });
}
