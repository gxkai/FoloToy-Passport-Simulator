import assert from "node:assert/strict";
import { once } from "node:events";
import http from "node:http";
import test from "node:test";

import * as app from "../server.mjs";

test("default server handles HTTP and network WebSocket upgrades", { timeout: 5000 }, async (t) => {
  const server = app.default;
  assert.ok(server instanceof http.Server);
  assert.equal(server.listening, false);
  const sockets = new Set();
  const trackSocket = (socket) => {
    sockets.add(socket);
    socket.once("close", () => sockets.delete(socket));
  };
  server.on("connection", trackSocket);
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => {
    server.off("connection", trackSocket);
    for (const socket of sockets) socket.destroy();
    return new Promise((resolve) => server.close(resolve));
  });

  const origin = `http://127.0.0.1:${server.address().port}`;
  const response = await fetch(`${origin}/api/runtime-config`);
  assert.equal(response.status, 200);
  await response.arrayBuffer();

  const request = http.request(`${origin}/api/emulator-network`, {
    headers: {
      connection: "Upgrade",
      upgrade: "websocket",
      origin,
      "sec-websocket-key": "dGhlIHNhbXBsZSBub25jZQ==",
      "sec-websocket-version": "13",
    },
  });
  request.end();
  const [upgradeResponse, socket] = await once(request, "upgrade");
  t.after(() => socket.destroy());
  assert.equal(upgradeResponse.statusCode, 101);
  socket.resume();
  socket.write(Buffer.from([0x88, 0x80, 0, 0, 0, 0]));
  await once(socket, "close");
});

test("HTML does not restrict iframe parent origins", async (t) => {
  const server = app.createAppServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(() => new Promise((resolve) => server.close(resolve)));
  const origin = `http://127.0.0.1:${server.address().port}`;

  for (const pathname of ["/", "/?play=100", "/index.html?play=100"]) {
    for (const method of ["GET", "HEAD"]) {
      const response = await fetch(`${origin}${pathname}`, { method });
      assert.equal(response.status, 200);
      const policy = response.headers.get("content-security-policy");
      const ancestors = policy.split(";")
        .map((directive) => directive.trim())
        .find((directive) => directive.startsWith("frame-ancestors "));
      assert.equal(ancestors, undefined);
      // Neither response header should restrict the embedding parent.
      assert.equal(response.headers.get("x-frame-options"), null);
      assert.match(
        policy,
        /script-src 'self' 'wasm-unsafe-eval' https:\/\/cloud\.umami\.is;/,
      );
      assert.match(policy, /connect-src 'self' https:\/\/gateway\.umami\.is;/);
      assert.equal(response.headers.get("cross-origin-embedder-policy"), "require-corp");
      assert.equal(response.headers.get("cross-origin-opener-policy"), "same-origin");
      assert.equal(response.headers.get("cross-origin-resource-policy"), "same-origin");
      assert.equal(response.headers.get("x-content-type-options"), "nosniff");
      assert.equal(response.headers.get("permissions-policy"), "camera=(), geolocation=(), serial=()");
      await response.arrayBuffer();
    }
  }
});
