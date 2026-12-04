import { expect, spyOn, test } from "bun:test";
import { adoptApp } from "../src/agent/apps.ts";
import { FRESH_ONLY, methods, needsOtp } from "../src/agent/rpc.ts";
import { apps, auditList } from "../src/agent/state.ts";

const known = (...units: string[]) => async (u: string) => units.includes(u);

test("adopting a running service registers an external app and audits it", async () => {
  const a = await adoptApp({ name: "passrank-rs", unit: "passrank-rs.service", upstream: "127.0.0.1:3200" }, "admin", known("passrank-rs.service"));
  expect([a.kind, a.external_unit, a.upstream, a.domains]).toEqual(["external", "passrank-rs.service", "127.0.0.1:3200", []]);
  expect(apps.get("passrank-rs")?.external_unit).toBe("passrank-rs.service");
  expect(auditList().some((r) => r.action === "apps.adopt" && r.actor === "admin")).toBe(true);
});

test("a port is optional", async () => {
  const a = await adoptApp({ name: "worker-rs", unit: "worker-rs.service" }, "admin", known("worker-rs.service"));
  expect(a.upstream).toBe("");
});

test("refuses bad names, units, ports, duplicates, pano's own units and missing units", async () => {
  const all = known("x.service", "pano-agent.service", "-opt.service", "passrank-rs.service", "tmpl@.service", "ok.service");
  const bad = (input: Record<string, unknown>) => expect(adoptApp({ name: "fresh-app", unit: "ok.service", ...input }, "admin", all)).rejects.toThrow();
  await bad({ name: "Bad Name" });
  await bad({ name: "passrank-rs" }); // name taken
  for (const unit of ["", "x", "x.socket", "/etc/systemd/system/x.service", "../x.service", "-opt.service", "tmpl@.service", "a b.service", "x.service\nExecStart=", "$(id).service"]) await bad({ unit });
  await bad({ unit: "pano-agent.service" });
  await bad({ unit: "pano-web.service" });
  await bad({ unit: "passrank-rs.service" }); // already another app's unit
  await bad({ unit: "ghost.service" }); // not on this server
  for (const upstream of ["0.0.0.0:3200", "127.0.0.1:0", "127.0.0.1:70000", "example.com:80", "127.0.0.1", "127.0.0.1:80/x"]) await bad({ upstream });
  expect(apps.get("fresh-app")).toBeNull();
});

test("the RPC asks systemd (read-only) and needs a code, but not a fresh one", async () => {
  // Dry-run systemctl knows no unit: nothing is registered.
  await expect(methods["apps.adopt"]!({ name: "ghost-app", unit: "ghost.service" }, "admin")).rejects.toThrow("no such service");
  expect(needsOtp("apps.adopt", {})).toBe(true);
  expect(FRESH_ONLY.has("apps.adopt")).toBe(false);
});

test("removing an adopted app never stops, disables or deletes its unit", async () => {
  await adoptApp({ name: "keep-me", unit: "keep-me.service", upstream: "127.0.0.1:3300" }, "admin", known("keep-me.service"));
  const lines: string[] = [];
  const spy = spyOn(console, "log").mockImplementation((...a: unknown[]) => void lines.push(a.join(" ")));
  try {
    await methods["apps.delete"]!({ name: "keep-me", confirm: "keep-me", removeFiles: true }, "admin");
  } finally {
    spy.mockRestore();
  }
  expect(apps.get("keep-me")).toBeNull();
  const cmds = lines.filter((l) => l.startsWith("[dry-run]"));
  expect(cmds.filter((l) => /keep-me/.test(l) || /\b(stop|disable|mask|kill|reset-failed)\b/.test(l))).toEqual([]);
});
