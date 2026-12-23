// The direct path of the portal bench (portal/e2e/bench): a WebSocket echo
// on the loopback, without TLS nor anything behind it. What the browser
// itself takes to send a message and to hand over the answer is measured
// with it, then taken off the round trips of the portal.
//
// Prints its port. Binary messages under 126 bytes only, one per frame, as
// the bench sends them; anything else closes the connection.
import { createHash } from "node:crypto";
import { createServer } from "node:http";

const server = createServer((_, response) => response.writeHead(426).end());
server.on("upgrade", (request, socket) => {
  // RFC 6455, § 4.2.2.
  const accept = createHash("sha1")
    .update(`${request.headers["sec-websocket-key"]}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
    .digest("base64");
  socket.setNoDelay(true);
  socket.on("error", () => socket.destroy());
  socket.write(
    `HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`,
  );
  let pending = Buffer.alloc(0);
  socket.on("data", (data) => {
    pending = Buffer.concat([pending, data]);
    while (pending.length >= 6) {
      const length = pending[1] & 0x7f;
      if (pending[0] !== 0x82 || (pending[1] & 0x80) === 0 || length > 125) {
        socket.destroy();
        return;
      }
      if (pending.length < 6 + length) {
        return;
      }
      const frame = Buffer.alloc(2 + length);
      frame[0] = 0x82;
      frame[1] = length;
      for (let i = 0; i < length; i += 1) {
        frame[2 + i] = pending[6 + i] ^ pending[2 + (i % 4)];
      }
      pending = pending.subarray(6 + length);
      socket.write(frame);
    }
  });
});
server.listen(0, "127.0.0.1", () => console.log(server.address().port));
