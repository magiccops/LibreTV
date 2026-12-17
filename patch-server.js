// Inject the IP-spoof-proof peer header patch into the standalone server.js
const fs = require('fs');
const p = '/app/server.js';
let s = fs.readFileSync(p, 'utf8');
const marker = '/* LIBRETV-PEER-HEADER-PATCH */';
if (!s.includes(marker)) {
  const patch = marker + `
const __http = require('http');
const __HEADER = 'x-letv-peer';
const __origCreateServer = __http.createServer.bind(__http);
__http.createServer = function (...args) {
  const last = args[args.length - 1];
  if (typeof last === 'function') {
    args[args.length - 1] = (req, res) => {
      try {
        delete req.headers[__HEADER];
        const ip = req.socket && req.socket.remoteAddress;
        if (ip) req.headers[__HEADER] = ip;
      } catch (_) {}
      return last(req, res);
    };
  }
  return __origCreateServer(...args);
};
`;
  fs.writeFileSync(p, patch + s);
  console.log('patched', p);
} else {
  console.log('already patched');
}
