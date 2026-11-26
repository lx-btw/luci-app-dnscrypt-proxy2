const { readFileSync } = require('node:fs');
const assert = require('node:assert/strict');
const stamps = Function('baseclass', readFileSync('files/www/luci-static/resources/dnscrypt/stamps.js', 'utf8'))({extend: v => v});
const vector = 'sdns://AgAAAAAAAAAAAAAPZG5zLmV4YW1wbGUub3JnCi9kbnMtcXVlcnk';
const r = stamps.parse('https://dns.example.org/dns-query');
assert.equal(r.stamp, vector);
assert.deepEqual(stamps.parse(vector), r);
const custom = stamps.parse('https://dns.example.org:8443/client/abc');
// Encoded independently with the Go DNS Stamps library shipped in dnscrypt-proxy 2.1.5.
assert.equal(custom.stamp, 'sdns://AgAAAAAAAAAAAAAUZG5zLmV4YW1wbGUub3JnOjg0NDMLL2NsaWVudC9hYmM');
assert.equal(custom.name, 'dns.example.org');
assert.equal(custom.details.Host, 'dns.example.org:8443');
assert.equal(custom.details.Path, '/client/abc');
assert.equal(stamps.parse(custom.stamp).stamp, custom.stamp);
const pinned = stamps.fromUrl('https://dns.example.org:8443/client/abc', '192.0.2.17');
assert.equal(pinned.address, '192.0.2.17');
assert.equal(pinned.endpoint, 'https://dns.example.org:8443/client/abc');
assert.equal(stamps.fromUrl(pinned.endpoint, pinned.address).stamp, pinned.stamp);
const ipv6 = stamps.fromUrl('https://dns.example.org/a%3Fb%23c%25', '2001:db8::10');
assert.equal(ipv6.address, '[2001:db8::10]');
assert.equal(ipv6.details.Path, '/a?b#c%');
assert.equal(stamps.fromUrl(ipv6.endpoint, ipv6.address).stamp, ipv6.stamp);
for (const ip of ['dns.example.org', '192.0.2.17:443', '[2001:db8::10]:443', '192.0.2.999', '2001:::10'])
    assert.throws(() => stamps.fromUrl('https://dns.example.org/dns-query', ip), undefined, ip);
assert.equal(stamps.parse('https://[::1]:8443/тест').details.Path, '/тест');
for (const input of ['http://example.org', 'sdns://AgA', vector + 'A', vector + '=', 'https://user@host/a', 'https://host/a?key=x', 'https://host/a#f', 'https://host/' + 'a'.repeat(255)])
    assert.throws(() => stamps.parse(input), undefined, input);
const fields = fields => fields.flatMap(b => [b.length, ...b]);
const bytes = s => Array.from(Buffer.from(s));
const crypt = [1, 7,0,0,0,0,0,0,0, ...fields([bytes('192.0.2.1'), Array(32).fill(11), bytes('2.dnscrypt-cert.test')])];
assert.equal(stamps.parse('sdns://' + Buffer.from(crypt).toString('base64url')).details.Provider, '2.dnscrypt-cert.test');
console.log('Stamp tests passed');
