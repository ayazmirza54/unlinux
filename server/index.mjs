// The Wisp proxy for unlinux. A browser tab can't open TCP connections, so the
// guest's connections travel here over a WebSocket and this opens the real ones.
// Guests do TLS themselves: the proxy sees host names and ports, not content.
//   npm install && PORT=8080 ALLOWED_ORIGINS=https://unlinux.vercel.app node index.mjs
import http from "node:http";
import { server as wisp, logging } from "@mercuryworkshop/wisp-js/server";

logging.set_level(logging.WARN);
Object.assign(wisp.options, {
  port_whitelist: [80, 443], // web traffic only: no mail relaying, no port scanning
  allow_udp_streams: false, // the unlinux kernel answers DNS itself
  allow_private_ips: false, // never reach into the network this runs in
  allow_loopback_ips: false,
  stream_limit_total: 64, // per visitor
});

// Only unlinux pages may connect. (A non-browser client can fake Origin; this stops other sites using it.)
const origins = (process.env.ALLOWED_ORIGINS || "https://unlinux.vercel.app").split(",").map((s) => s.trim());

const server = http.createServer((req, res) => {
  res.writeHead(200, { "content-type": "text/plain" });
  res.end("unlinux network proxy (Wisp). Connect with a WebSocket from an unlinux page.\n");
});
server.on("upgrade", (req, socket, head) => {
  if (!origins.includes(req.headers.origin)) {
    socket.end("HTTP/1.1 403 Forbidden\r\n\r\n");
    return;
  }
  req.url = "/"; // wisp-js serves Wisp on paths ending in "/"
  wisp.routeRequest(req, socket, head);
});
server.listen(Number(process.env.PORT) || 8080, "0.0.0.0", () => console.log(`unlinux wisp proxy on :${server.address().port}, origins: ${origins.join(", ")}`));
