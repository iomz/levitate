import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtempSync, writeFileSync, rmSync } from "node:fs";
import { createServer, type AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";

async function port() {
  const socket = createServer().listen(0, "127.0.0.1");
  await once(socket, "listening");
  const value = (socket.address() as AddressInfo).port;
  socket.close();
  return value;
}

it("shares one lazy worker across isolated listeners and recovers after exit", async () => {
  const dir = mkdtempSync(join(tmpdir(), "levitate-"));
  const path = join(dir, "config.toml");
  const [outer, inner] = await Promise.all([port(), port()]);
  writeFileSync(path, `
[server]
name = "test"
port = ${outer}
[auth]
mode = "bearer"
token = "outer"
[local]
port = ${inner}
token_env = "TEST_INNER"
backends = ["one"]
${["one", "two"].map(id => `
[backends.${id}]
mcp_path = "/${id}"
idle_timeout_seconds = 1
[backends.${id}.stdio]
command = "node"
args = ["test/fixtures/fake-stdio-server.mjs"]
`).join("")}`);
  const child = spawn(process.execPath, ["--import", "tsx", "src/index.ts"], {
    env: { ...process.env, LEVITATE_CONFIG: path, TEST_INNER: "inner" },
  });
  let logs = "";
  for (const stream of [child.stdout, child.stderr]) stream.on("data", chunk => logs += chunk);
  const starts = () => logs.split("\n").filter(line => line.includes('"backend process started"'));
  const url = (p: number) => "http://127.0.0.1:" + p;
  const list = (p: number, token: string, endpoint = "/one") => fetch(url(p) + endpoint, {
    method: "POST",
    headers: {
      Authorization: "Bearer " + token,
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
    },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  try {
    await vi.waitFor(async () => expect((await fetch(url(inner) + "/ready")).status).toBe(200), { timeout: 4000 });
    expect((await list(inner, "outer")).status).toBe(401);
    expect((await list(outer, "inner")).status).toBe(401);
    expect((await list(inner, "inner", "/two")).status).toBe(404);
    expect(starts()).toHaveLength(0);
    const replies = await Promise.all([list(inner, "inner"), list(outer, "outer")]);
    for (const reply of replies) expect(await reply.text()).toContain("fake_allowed");
    expect(starts()).toHaveLength(1);
    process.kill(JSON.parse(starts()[0]).pid, "SIGTERM");
    await vi.waitFor(() => expect(logs).toContain("stopped unexpectedly"));
    expect(await (await list(inner, "inner")).text()).toContain("fake_allowed");
    await vi.waitFor(() => expect(logs).toContain('"backend process stopped"'), { timeout: 4000 });
    expect(starts()).toHaveLength(2);
    expect(await (await list(outer, "outer")).text()).toContain("fake_allowed");
    expect(starts()).toHaveLength(3);
  } catch (error) {
    console.error(logs);
    throw error;
  } finally {
    if (child.exitCode === null && child.kill()) await once(child, "exit");
    rmSync(dir, { recursive: true });
  }
}, 15000);

it("keeps a forwarded call alive after the HTTP lease ends", async () => {
  const { StdioMcpBackend } = await import("../src/mcp/backend.js");
  const { getBackendConfigs, parseConfigText } = await import("../src/config.js");
  const { createLogger } = await import("../src/logging.js");
  const [config] = getBackendConfigs(parseConfigText(`
[server]
name = "test"
[auth]
mode = "bearer"
token = "test"
[backends.one]
mcp_path = "/one"
idle_timeout_seconds = 1
[backends.one.stdio]
command = "node"
args = ["test/fixtures/fake-stdio-server.mjs"]
`));
  const pool = new StdioMcpBackend(config, createLogger("error"));
  try {
    const worker = await pool.acquire();
    let finish!: () => void;
    const pending = pool.forward(worker, () => new Promise<void>(resolve => { finish = resolve; }));
    pool.release();
    await new Promise(resolve => setTimeout(resolve, 1200));
    expect(worker.isReady()).toBe(true);
    finish();
    await pending;
    await vi.waitFor(() => expect(worker.isReady()).toBe(false), { timeout: 3000 });
  } finally {
    await pool.close();
  }
});
